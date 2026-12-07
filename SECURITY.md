# Security Policy

`hiss` is a maximally-static implementation of post-quantum handshakes
(PQNoise, over ML-KEM) and, for peers that speak classical Noise, of a curated
subset of the [Noise Protocol Framework](https://noiseprotocol.org/), the
classical Diffie–Hellman suites, with a pluggable crypto-provider abstraction
(software and Apple Secure Enclave backends). PQNoise is a published design
(ACM CCS 2022), not yet a standard: it builds on Noise and is not part of the
Noise specification.

> ⚠️ **`hiss` is pre-1.0 (`0.5.x`) and has not been independently audited.**
> Do not use it to protect anything you cannot afford to lose. The API and the
> security posture described here may change before 1.0.

This document states what `hiss` defends against, what it does not, how to report
a vulnerability, and the concrete cryptographic posture of each backend — with the
validated evidence behind every claim.

## Reporting a vulnerability

**Please report security issues privately. Do not open a public issue or PR for a
suspected vulnerability.**

Use GitHub's private vulnerability reporting:

➡️ **<https://github.com/primetype/hiss/security/advisories/new>**

(Repository → **Security** tab → **Report a vulnerability**.)

Please include enough detail to reproduce — the affected backend/pattern, a proof
of concept or failing test if you have one, and the version/commit. We will
acknowledge the report, work with you on an assessment, and coordinate a fix and
disclosure. As a pre-1.0 project run by a small team there is no formal SLA, but we
treat cryptographic issues as the highest priority.

If you cannot use GitHub advisories, contact the maintainer listed in
[`Cargo.toml`](Cargo.toml).

### Supported versions

| `hiss` version | Supported |
|----------------|-----------|
| `0.5.x` (latest) | ✅ |
| anything older   | ❌ |

Being pre-1.0, only the most recent `0.5.x` release of `hiss` receives fixes;
there are no backports. The Apple-platform companion crate `hiss-apple` is
versioned separately: only its latest release receives fixes.

## Scope

`hiss` deliberately implements a **small, curated surface** rather than the full
Noise matrix. The security claims below apply only to this surface:

| Component | Supported |
|-----------|-----------|
| PQNoise handshake patterns | `pqN`, `pqNN`, `pqNK`, `pqNX`, `pqKN`, `pqKK`, `pqKX`, `pqXN`, `pqXK`, `pqXX`, `pqIN`, `pqIK`, `pqIX`, `pqIKpsk1` — the fourteen markers in `hiss::noise::pattern::pq`: the thirteen of the PQNoise paper and `pqIKpsk1`, which the paper does not define. See [PQNoise handshakes](#pqnoise-handshakes) |
| KEMs (PQNoise patterns) | **ML-KEM-768** and **ML-KEM-1024** (FIPS 203; Noise names `MLKEM768`, `MLKEM1024` — an unofficial convention) |
| Classical handshake patterns, for peers that speak classical Noise | `N`, `K`, `Kpsk0`, `IKpsk1`, `IK`, `NK`, `IX`, `XK`, `NN`, `XX`, `X`, `NX`, `XN`, `KN`, `KK`, `KX`, `IN` — the seventeen markers in `hiss::noise::pattern`: **all fifteen** of the specification's fundamental patterns plus two PSK variants (`Kpsk0`, `IKpsk1`). Any other pattern declared with `noise!` is outside this table and carries none of the claims below — including `NNpsk0`, `NNpsk2` and `XXpsk3`, which the test suite declares to exercise the macro's `psk` token at every position |
| Noise DH curves (classical patterns) | NIST **P-256**, **P-384** and **P-521** (Noise names `P256`, `P384`, `P521` — unofficial registry names, not curves in the specification; P-384 and P-521 are DH-only and software-only), **X25519** (the Noise `25519` curve, Curve25519 / RFC 7748), and **X448** (the Noise `448` curve, RFC 7748) |
| Signatures | **ML-DSA-87** and ML-DSA-65 (FIPS 204; pure, context fixed in the type; hedged in software (`MlDsaSigner`)), for identity signing beside the channel — the handshake never signs. For systems that use classical signatures: **Ed25519** (standalone signing; not a Noise DH curve — and since 0.3.0 not a `DhCurve` at all, so the type system enforces it) and **P-256** ECDSA (RFC 6979 deterministic nonces and low-S on the software backend; the Secure Enclave backend uses the platform's own nonces and does not normalize `s`). |
| AEAD cipher | **ChaCha20-Poly1305** and **AES-256-GCM** — the Noise specification's two (§12.3 `ChaChaPoly`, §12.4 `AESGCM`) |
| Hash | **BLAKE2b-512**, **SHA-512**, **SHA-256**, **BLAKE2s** — the Noise specification's four (§12.5 SHA256, §12.6 SHA512, §12.7 BLAKE2s, §12.8 BLAKE2b) — and **SHA-384** (name `SHA384`, unofficial; HASHLEN 48, outside the specification's 32 or 64; for a policy that requires SHA-384) |
| Backends | **Software** (default, all platforms incl. WASM) and **Apple Secure Enclave** (macOS/iOS, opt-in) |

**PQNoise handshakes** — Noise patterns whose key agreement is ML-KEM-768 or
ML-KEM-1024 (FIPS 203) instead of Diffie–Hellman — are provided as fourteen
patterns in `hiss::noise::pattern::pq` (the thirteen of the PQNoise paper and
`pqIKpsk1`). Their wire format, validity rules and per-pattern properties are
specified in `docs/pqnoise.md`; their security caveats are in
[PQNoise handshakes](#pqnoise-handshakes) below. Where this document does not
name PQNoise, what it says about handshakes concerns the classical
Diffie–Hellman patterns. What applies to ML-KEM as a primitive is in
[Validated test vectors](#validated-test-vectors),
[Randomness requirements](#randomness-requirements) and
[Secret handling and zeroization](#secret-handling-and-zeroization).
ML-DSA (FIPS 204) signs beside the channel, never in a handshake; what
applies to it is in the same three sections, in
[Signature malleability and encoding](#signature-malleability-and-encoding)
and in [Known limitations and non-goals](#known-limitations-and-non-goals).

The Apple-platform companion crate `hiss-apple/` (Secure Enclave custody of
static ML-KEM keys), a separate crate with its own version numbers, is not
part of the `hiss` package and is not in the table above; reports about it are
welcome and are assessed against the claims
[PQNoise handshakes](#pqnoise-handshakes) makes about it.

> **The DH curves do not carry the same assurance surface.** All five DH
> curves (`P-256`, `P-384`, `P-521`, `25519`, `448`) are fully shipped Noise
> handshake curves, but the validation behind them differs:
>
> - **Contributory-behaviour / low-order check.** P-256, P-384 and P-521 ECDH
>   **reject** a degenerate (point-at-infinity) shared secret. **X25519 and X448
>   do not perform any low-order or contributory key check** — per RFC 7748 a
>   low-order peer key simply yields an **all-zero shared secret** rather than
>   an error. This is spec-conformant (the check is optional in RFC 7748), but
>   it means the Curve25519 / Curve448 paths give the caller no signal on a
>   degenerate DH.
> - **Frozen known-answer coverage spans P-256, X25519 and X448, but from
>   different sources.** X25519 and X448 carry frozen **third-party**
>   (`cacophony`) Noise vectors across all seventeen patterns, both ciphers and
>   the specification's four hashes, and X25519 additionally has byte-for-byte
>   live interop with [snow](https://crates.io/crates/snow) — which runs in
>   the separate `hiss-interop` crate, monthly, on pushes to `main` and on
>   demand, not under `cargo test`.
>   P-256 keeps its own frozen corpus, but
>   that one is agreement-with-snow by necessity — P-256 is not in the Noise
>   specification, so no third-party P-256 Noise vectors exist.
> - **P-384 and P-521 have no second source above the primitive.** Their ECDH
>   is pinned by RFC 5903, Wycheproof and NIST CAVP vectors, but no other
>   Noise implementation is known to speak `P384` or `P521` (`snow` does
>   not), so at the handshake level they have only `hiss` ↔ `hiss` round
>   trips and a small regression lock of `hiss`'s own output. A bug that is
>   symmetric between the two ends of a `hiss` handshake would not be
>   caught. See [Validated test vectors](#validated-test-vectors).
> - **No constant-time claim for P-256, P-384 and P-521 in software on this
>   release.** `hiss` requires `eccoxide` 0.6.0. The claim earlier releases
>   made for software P-256 rested on the `eccoxide` releases they required
>   (0.5.0 for `hiss` 0.4.3 to 0.5.2), and is not carried over to 0.6.0. The
>   Secure Enclave P-256 path does not use `eccoxide` for any private-key
>   operation. See
>   [Side-channel posture](#side-channel-posture-per-backend).
>
> Ed25519 is exposed for **standalone** signing through the provider API; it is not
> used as the curve inside a Noise pattern, and cannot be.

## Threat model

### Adversary

We assume an active network attacker who can read, drop, reorder, replay, and
inject ciphertext on the wire, and who may know the long-term static public keys of
the parties. The attacker does **not** know the private keys held by an honest party
or a pre-shared key (PSK) they do not possess, and does not control the honest
party's host OS or RNG.

Both parties' random number generators are assumed sound. Every statement in
this repository, and in the documentation `noise!` generates, about what a
handshake or a transport gives — among them that a read, `confirm` or `vouch`
proves something, that a party, a payload or a channel is authenticated, that a
key or a secret is fresh, that only some party can read, follow or produce
something, and that a tampered or replayed message is rejected or that a
pattern resists replay — assumes, unless it says otherwise, that neither
party's random number generator is predictable and that neither party's
generator state repeats. A generator state repeats, for example, when a forked
process continues a generator that was seeded before the fork, when a process
or a machine is restored from a snapshot, when a provider is cloned together
with a generator whose clone copies its state, and when a generator is seeded
with a fixed value. These are examples, not a complete list. The same
statements assume that a handshake or a session exists once: one that is copied
or restored with its process (a fork, a snapshot) is in each copy what it was,
with the same keys and nonce counters, whatever generator is in use. `hiss`
offers no protection to a party whose generator state repeats, or whose
handshake or session is copied: see `docs/pqnoise.md`, § Randomness: a state
that repeats. What a predictable generator costs is under
[PQNoise handshakes](#pqnoise-handshakes).

### In scope

- Confidentiality and integrity of payloads, to the degree each handshake pattern
  provides (see [PQNoise handshakes](#pqnoise-handshakes) and the classical
  per-pattern table below).
- Sender/recipient authentication, to the degree each pattern provides.
- Rejection of tampered handshake and transport messages, and of replayed and
  out-of-order messages on the in-order `Transport` (systematically tested; see
  [Validated test vectors](#validated-test-vectors)). Wrong-length input is
  rejected too, but no longer by a run-time sweep: a truncated or over-length
  **handshake** message cannot be constructed — `read_message_N` takes
  `&[u8; MSGn_SIZE]`, so it is a compile error, pinned by a `compile_fail`
  doctest on `noise!` — and a **transport** message shorter than the tag or
  longer than the 65535-byte Noise maximum is rejected at run time.
- Rejection of malformed or invalid peer public keys without panicking. For
  **P-256, P-384 and P-521**, rejection extends to a **degenerate (identity) DH
  output**; for **X25519 / X448**, a low-order peer key yields an **all-zero
  shared secret** rather than an error (per RFC 7748 — see the [Scope](#scope)
  note).
- Deterministic, non-malleable ECDSA signing (RFC 6979 + low-S) on the software
  P-256 backend. Secure Enclave signatures use the platform's own nonces and are
  not low-S-normalized; see
  [Signature malleability and encoding](#signature-malleability-and-encoding).
- ML-DSA-87 and ML-DSA-65 signing and verification as FIPS 204 specifies
  them, in the encodings and under the checks described in
  [Signature malleability and encoding](#signature-malleability-and-encoding).

> **Mutual authentication is conditional — on the application checking the
> peer's static key, and on which side's completion you are looking at.**
> Completing a handshake proves, at most, that the peer holds the private half of
> *a* static key — not that you trust that identity. hiss surfaces that key via
> `Transport::remote_static()` (and the handshake state's `remote_static()` or
> `claimed_static()` accessor) but does **not** check it against any policy for
> you; the application must compare it to its own trust store / allow-list and
> reject unknown peers. See `examples/tcp_pqxx_channel.rs` (and, for a peer
> that speaks classical Noise, `examples/tcp_xx_channel.rs`).
>
> And completing does not prove the same thing on both sides. In the
> **PQNoise** patterns the deferral is in the types: a side whose peer is still
> unproven completes into a `PendingTransport` and sees the peer only as
> `Claimed` until `confirm()` accepts the peer's first transport record (see
> [PQNoise handshakes](#pqnoise-handshakes)); a side that completes into a
> `Transport` holds a peer static that is proven, or none at all where the
> peer is anonymous. The exception is `PendingTransport::into_unverified()`, the
> path for an application that confirms the peer itself (for example over
> datagrams): its `Transport` holds the static the peer only claimed until a
> record from the peer opens under the transport's receive key, which the
> application, not hiss, observes.
>
> For the classical patterns, for peers that speak classical Noise, what
> completion proves follows Noise §7.7 (payload security properties), and hiss
> does not encode the cases below in its types: a classical responder gets a
> full `Transport` whether or not the initiator is proven yet.
>
> - **The initiator's completion proves the responder** in NK, NX, KK, KX, XK,
>   XX, IK, IKpsk1 and IX: the responder's last message has source property 2
>   (sender authentication resistant to key-compromise impersonation).
> - **The responder's completion proves the initiator** only in XN, XK and XX,
>   whose last message (`-> s, se`) the initiator writes.
> - **KN, IN, KX and IX responders complete with the initiator unproven.** The
>   responder's evidence binding the initiator's ephemeral to its static arrives
>   with the initiator's **first transport record** (source property 2); until
>   then an active attacker can have impersonated the initiator.
> - **KK, IK and IKpsk1 responders complete holding only the `ss` evidence of
>   message 1**, which is vulnerable to key-compromise impersonation (source
>   property 1: anyone holding the responder's static private key — and, for
>   IKpsk1, the PSK — can forge it). It becomes KCI-resistant at the
>   initiator's first transport record.
> - **One-way recipients (K, X, Kpsk0) hold only replayable, KCI-vulnerable
>   sender authentication** (source property 1, on `ss`): the message could come
>   from the sender or from anyone holding the recipient's own static private
>   key (and, for Kpsk0, the PSK), and can be replayed. N's sender is
>   anonymous. **A one-way sender's completion proves nothing about the
>   recipient**: it never hears back.
> - NN, and the anonymous side of NK, NX, XN, KN and IN, prove nothing.

### Out of scope

- A compromised host OS, a malicious or broken RNG supplied by the caller, or
  one whose state repeats (for example a forked process that continues a
  seeded generator, a restored snapshot, a cloned provider, a fixed seed), a
  handshake or session that is copied or restored with its process (see
  [Adversary](#adversary) and `docs/pqnoise.md`, § Randomness: a state that
  repeats), or physical/hardware attacks beyond what the platform or Secure
  Enclave mitigates.
- Traffic analysis (message sizes and timing of the application protocol itself).
- Timing side channels in the software P-256, P-384 and P-521 backend, on this
  release. Earlier releases listed constant-time secret-scalar point
  multiplication in the software P-256 backend as in scope; that claim is
  withdrawn. It is not carried over to `eccoxide` 0.6.0, which this release
  requires, and `hiss` makes no constant-time claim for that backend — see
  [Side-channel posture](#side-channel-posture-per-backend).
- Patterns, KEMs, curves, signature schemes and variants (e.g. ML-DSA-44,
  HashML-DSA), ciphers, or hashes outside the [Scope](#scope) table.
- Replay protection for the one-way patterns (`pqN`, and the classical
  `N`/`K`/`Kpsk0`/`X`) — they are one-shot seals by construction; among the
  classical patterns, replay resistance is a property only of the interactive
  handshakes, which is every other classical pattern in the [Scope](#scope)
  table. See the per-pattern tables.
- Replay and reordering protection in **datagram mode** (`Transport::into_datagram` /
  `into_datagram_with_epoch`). `DatagramRecv::decrypt_at` keeps no record of what it
  has opened: it accepts counters in any order (within the current and previous key
  epoch, under `into_datagram_with_epoch`) and will open the same counter as many
  times as it is asked to — Noise §11.4
  leaves delivery semantics to the application, which must track the counters it has
  accepted itself (e.g. a sliding receive window). Tamper rejection and send-side
  nonce-reuse safety still hold.
- Anything a caller does with secret bytes after copying them out of a `hiss` type
  (e.g. via `seed()` or `to_seed()`).

### PQNoise handshakes

> **There is no standard for PQNoise.** There is no specification beyond the
> paper (Angel et al., CCS 2022; ePrint 2022/539, revision of 2023-09-25), which
> does not fix a byte-level wire format, and no standards-body test vectors.
> `hiss` follows the token processing of the paper authors' reference code as
> carried forward by clatter 2.3.0, including `skem` → `MixKeyAndHash`, which
> differs from the paper's Algorithm 1. The protocol-name tokens `MLKEM768` and
> `MLKEM1024` are an unofficial convention. The ML-KEM primitive is pinned by
> NIST ACVP and Wycheproof vectors; the handshakes above it are pinned against
> one third-party implementation, clatter 2.3.0, by frozen vectors it generated
> (`tests/pqnoise_kat.rs`, every `cargo test` in the repository) and by live interop in
> `hiss-interop` — agreement with one implementation, not conformance. `pqN`
> is not among them: clatter has no `pqN`, so `hiss`'s `pqN` bytes have been
> compared with no other implementation, and only a lock of `hiss`'s own
> output holds them. `pqIKpsk1` is not defined in the paper and has no security
> proof. `hiss`'s own validity rule for KEM patterns — a party never encrypts
> before mixing fresh key material of its own — is its adaptation of Noise §7.3
> rule 4, enforced by `noise!` and at run time; it is not from the paper and has
> no proof. Identity hiding is not analysed by the paper, and ML-KEM ciphertext
> anonymity is proven only for its round-3 predecessor.

**Which pattern.** Start from `pqXX`: nothing is arranged in advance, and
both sides end up proven, the responder by message 4 and the initiator by its
first transport record. Use `pqIK` when the initiator already knows the
responder's public key; `pqIKpsk1` when a ceremony also issued each device a
pre-shared key; `pqXK` for the same pre-knowledge as `pqIK` with the
initiator's static key sent in message 3 rather than message 1; `pqKK` when
both public keys were exchanged in advance, so that neither static key goes
on the wire. A `pqIKpsk1` responder looks up the PSK by the initiator's
claimed key in `read_message_1_with` and rejects a key it did not enrol: if
every device shares one PSK and the responder accepts any key that brings
it, any holder of the PSK completes the handshake under a key of its own.
The PSK does not hide the initiator's static key. In `pqIK`, `pqIKpsk1`,
`pqXK`, `pqKK` and `pqNK`, every message 1 costs the responder a
decapsulation with its static key before anything about the initiator is
proven: on an exposed server, rate-limit message 1, or prefer `pqXX`, whose
first static decapsulation comes after a round trip — above all when the
static key is in the Secure Enclave (`hiss-apple/`). `pqIX` needs
nothing pre-shared but sends the initiator's static key in the clear in
message 1. `pqNK` leaves the initiator anonymous. `pqNN` proves neither side:
use it only with authentication layered on top. `pqN` is a one-way seal to a
known public key. Identity hiding is not analysed for any PQNoise pattern.
Every one is pure ML-KEM, with no hybrid mode.

| Pattern | Msgs | Responder proven at | Initiator proven at | Completes pending | `Claimed` payloads | Message-1 payload | Weak forward secrecy (active attacker) |
|---------|:----:|---------------------|---------------------|-------------------|--------------------|-------------------|----------------------------------------|
| **`pqXX`** | 4 | msg 4 | its first transport record | responder | msg 2, msg 3 | not encrypted | msg 3; msg 4 and the responder's pending sends |
| `pqIK` | 2 | msg 2 | its first transport record | responder | msg 1 | no forward secrecy | msg 2 and the responder's pending sends |
| `pqIKpsk1` | 2 | msg 2 | its first transport record | responder | msg 1 | no forward secrecy (the PSK also protects it) | msg 2 and the responder's pending sends (the forger also needs the PSK) |
| `pqXK` | 4 | msg 2 | its first transport record | responder | msg 3 | no forward secrecy | msg 4 and the responder's pending sends |
| `pqIX` | 3 | its first transport record | msg 3 | initiator | msg 1, msg 2 | not encrypted | msg 2; msg 3 and the initiator's pending sends |
| `pqNK` | 2 | msg 2 | anonymous | — | — | no forward secrecy | — |
| `pqNN` | 2 | anonymous | anonymous | — | — | not encrypted | — |
| `pqNX` | 3 | its first transport record | anonymous | initiator | msg 2 | not encrypted | msg 3 and the initiator's pending sends |
| `pqKN` | 2 | anonymous | its first transport record | responder | msg 1 | not encrypted | msg 2 and the responder's pending sends |
| `pqKK` | 2 | msg 2 | its first transport record | responder | msg 1 | no forward secrecy | msg 2 and the responder's pending sends |
| `pqKX` | 3 | its first transport record | msg 3 | initiator | msg 1, msg 2 | not encrypted | msg 2; msg 3 and the initiator's pending sends |
| `pqXN` | 4 | anonymous | its first transport record | responder | msg 3 | not encrypted | msg 4 and the responder's pending sends |
| `pqIN` | 2 | anonymous | its first transport record | responder | msg 1 | not encrypted | msg 2 and the responder's pending sends |
| `pqN` | 1 | never (one-way) | anonymous | — (one-way: `TransportSend` / `TransportRecv`) | — | no forward secrecy, and neither has the transport data after it | — |

"Not encrypted" means no key is mixed before that payload: send nothing there
that needs confidentiality. No message-1 payload is replay-protected when
read, in any pattern: a recorded message 1 reads again at a fresh responder,
and `pqIKpsk1`'s PSK does not prevent that. One listed as `Claimed` is not
sender-authenticated. "No forward secrecy" and "weak forward secrecy"
are as described under **Authentication is deferred** below; "pending sends"
are what the side that completes pending sends before `confirm()`. Source,
with the messages of every pattern: `docs/pqnoise.md`, § Patterns.

- **Authentication is deferred.** In 11 of the 13 interactive patterns (10 of
  the paper's 12, and pqIKpsk1) one side finishes the handshake before its
  peer has proven its static key. `hiss` returns a `PendingTransport` to that
  side, exposes the peer's key only as `Claimed`, and gives a full `Transport`
  only after `confirm()` accepts the peer's first record — or, for an
  application that confirms the peer itself (over datagrams, for instance),
  through `into_unverified()`, after which the first record from the peer that
  opens is the same proof, checked by that application rather than by hiss.
  **Every payload a party encrypts after encapsulating to a peer static key
  that is not yet proven, up to the peer's proving message, has at most weak
  forward secrecy.** In a first message — pqN, pqNK, pqKK, pqXK, pqIK and
  pqIKpsk1, and for pqN all transport data too — it has none: anyone who
  records it and later obtains the recipient's static key (and the PSK, for
  pqIKpsk1) reads it, as with any 0-RTT payload. Later in the handshake it
  takes an active attacker: one who forged the peer's earlier messages and
  later compromises the claimed static key reads it. That covers what the
  pending side sends before `confirm()`, and also handshake messages sent by
  the other side — msg 2 of pqKX and pqIX, msg 3 of pqXX. The per-pattern
  table is in `docs/pqnoise.md`, § "Forward secrecy of payloads sent to an
  unproven peer".
- **Claimed payloads.** Handshake payloads read while the sender's static key is
  known but not yet proven — msg 1 of pqKN, pqKK, pqKX, pqIN, pqIK, pqIKpsk1 and
  pqIX; msg 2 of pqNX, pqKX, pqIX and pqXX; msg 3 of pqXN, pqXK and pqXX — are not
  sender-authenticated and are returned as `Claimed`. `Transport::vouch` releases
  one only on the confirmed transport of the same handshake; a transport taken
  with `into_unverified()` vouches for nothing, and the application on that
  path releases a claim itself (`Claimed::into_unverified`) once a record from
  the peer has opened. For pqKK, pqIK, pqIKpsk1, pqNX, pqKX, pqIX, pqXN, pqXK
  and pqXX this is a loss against the classical pattern. pqIK's msg-1 payload
  is neither sender-authenticated nor replay-protected when read.
- **One-way `pqN`** gives the recipient a receive-only transport: it must not
  send, and cannot. The classical one-way patterns (N, K, Kpsk0, X) do the
  same.
- **Which side's completion proves what.** A side that completes into a
  `Transport` holds a proven peer static, or has an anonymous peer: the peer is
  proven for the initiator of pqNK, pqKK, pqXK, pqXX, pqIK and pqIKpsk1 and for
  the responder of pqKX and pqIX. A side that completes into a
  `PendingTransport` — the responder of pqKN, pqKK, pqXN, pqXK, pqXX, pqIN,
  pqIK and pqIKpsk1; the initiator of pqNX, pqKX and pqIX — has proven nothing
  about its peer until `confirm()` succeeds (on the `into_unverified()` path,
  until a record from the peer opens under the transport's receive key).
  Unlike the classical `ss` of KK/IK/IKpsk1, a PQNoise message 1 carries no
  static-to-static evidence at all: before confirmation the peer is a claim,
  not a KCI-vulnerable proof.
- **Hand-driven handshakes fail closed.** The engine re-checks the
  own-freshness rule at run time (`HandshakeError::FreshnessViolation`) and
  refuses to mint a `Transport` while the peer's static is unconfirmed
  (`HandshakeError::UnconfirmedPeer`). A confirmation is tied to the key it
  challenged: replacing the peer's static clears it, and a
  `PendingTransport` is refused for a static this side never sent an `skem`
  to. So a sequence driven through the `#[doc(hidden)]` support functions
  rather than `noise!` cannot produce a transport that `vouch`es for an
  unproven peer.
- **A KEM provider fault is reported, not disguised.** An error from the
  KEM provider's decapsulation is `HandshakeError::Crypto` with the
  provider's error as its source, distinct from a failed tag. This is
  sound because decapsulation rejects implicitly: a conforming provider
  (hiss's own, or one meeting the `KemProvider` contract) never errors on
  a ciphertext, so the error carries nothing about the peer's message.
  Applications must treat it like a failed tag in what they send back to
  the peer.
- **No randomness hardening by default.** A handshake draws every coin
  from the provider's generator; the paper's SEEC construction is not
  part of the handshake. A caller can harden its generator
  (`hiss::provider::Hedged`, with `hiss::provider::HedgedKem` for
  PQNoise; `docs/pqnoise.md`, § Randomness: hardening the generator);
  hiss does not do so by default, and that hardening is unreviewed.
  Without it, **a predictable RNG on either side costs authentication
  as well as confidentiality**: a responder whose coins can be
  predicted accepts an impersonated initiator from anyone who knows
  that initiator's public key, and an initiator whose coins can be
  predicted accepts an impersonated responder. Classical `IK` keeps
  both authentications in that case; pqIK does not.

**Static-key custody on Apple platforms (companion crate `hiss-apple/`,
separate from the `hiss` package).** On macOS and iOS 26 or later,
`hiss-apple/` can hold a PQNoise party's static ML-KEM key in the Secure
Enclave. Ephemeral keys and encapsulation stay in software, and the wire format
is unchanged.

- Decapsulation with the static key runs inside the Secure Enclave, and the key
  cannot be exported.
- The key record is bound to the device, per Apple, but not to the app: another
  process of the same user that obtains a copy can use it. Keep it in the Data
  Protection Keychain under an access group, as the crate's keychain helper
  does.
- An attacker running code on the device can use the key while that lasts: to
  impersonate the party, or to decrypt recorded pqIK first messages.
- The record is checksummed, not authenticated, and the checksum can be
  recomputed by whoever can rewrite the record. Such a writer can make loading
  fail; under any policy, substitute a different key unless the app compares
  the enrolled public key; and, for a software record, change the seed's second
  half without changing the public key, which only a comparison with the record
  fingerprint pinned at enrolment detects.
- Where the device has no Secure Enclave available, software custody is used,
  and each key records which custody it has.
- **No Secure Enclave path of `hiss-apple/` is exercised in CI.** GitHub macOS
  runners are not expected to expose a Secure Enclave, so the crate's enclave
  tests skip there. They are run on a Mac with a Secure Enclave before every
  release of `hiss-apple`, and before a release of `hiss` that changes the KEM
  provider interface, the ML-KEM types or the PQNoise engine.

### Per-pattern security properties: classical patterns, for peers that speak classical Noise

These follow the payload-security properties defined by the Noise specification for
the one-way and interactive patterns. Two different things establish `hiss`'s
conformance to them, and they are worth keeping apart.

**What every build of the repository checks** is the **frozen** corpora: the P-256
known-answer vectors across all seventeen patterns, and the third-party `cacophony`
corpus replayed over X25519 and X448 across all seventeen patterns in both roles. These
are files of bytes; replaying them needs no second Noise implementation, so they run on
every `cargo test` in the repository and in every release gate. The files are not part
of the published crate (see [Validated test vectors](#validated-test-vectors)).

**Where the P-256 bytes came from** is byte-for-byte agreement with
[snow](https://crates.io/crates/snow), the reference implementation — **not** an
independent standards-body vector set, because P-256 is not part of the Noise spec
(see the provenance note under
[Validated test vectors](#validated-test-vectors)). That agreement is a statement
about generation time. It is *re-checked* live by the suite in the separate
`hiss-interop` crate — over P-256 for eleven of the seventeen patterns (`N`, `K`,
`Kpsk0`, `IKpsk1`, `IK`, `NK`, `IX`, `XK`, `NN`, `XX`, `X`), and over X25519 across
`N` / `IK` / `XX` (plus `N` / `NN` / `XX` / `IK` / `Kpsk0` with AESGCM) — which runs
monthly, on pushes to `main` and on demand, rather than on every `cargo test`. `NX`,
`XN`, `KN`, `KK`, `KX` and `IN` have no live counterpart: their frozen P-256 bytes are
snow's output from the last `#[ignore]` generator run, and only the frozen replay
checks `hiss` against them.

| Pattern | Flow | Sender authentication | Confidentiality to recipient | Forward secrecy | Replay resistance | PSK |
|---------|------|-----------------------|------------------------------|-----------------|-------------------|-----|
| **N** | one message (`-> e, es`) | **none** — sender is anonymous | encrypted to the recipient's known static key | sender-side only (fresh ephemeral per message); **lost if the recipient's static key is compromised** | **no** (one-way) | — |
| **K** | one message (`-> e, es, ss`) | sender's static key, **vulnerable to key-compromise impersonation** (auth rests on the static–static `ss` DH) | encrypted to the recipient's known static key | sender-side only | **no** (one-way) | — |
| **Kpsk0** | one message (`-> psk, e, es, ss`) | sender's static key **plus a PSK** (a second factor) — but the static-key half is the same static–static `ss` DH as `K`'s and is **equally vulnerable to key-compromise impersonation**; the PSK is what an attacker additionally needs, not a repair of `ss`. (The specification tabulates no psk-modified pattern, so this is read across from `K`, whose msg1 this is with `psk` prepended.) | recipient's static key **plus the PSK** — an attacker needs the relevant private key *and* the PSK | sender-side only | **no** (one-way) | position 0 |
| **IKpsk1** | two messages (`-> e, es, s, ss, psk` / `<- e, ee, se`) | **mutual** — responder authenticated to the initiator via `es`/`ss` (the DHs that bind the responder's static key); initiator authenticated to the responder via `ss` then `se` — **plus a PSK** | recipient's static key plus the PSK; the initiator's identity is hidden from a passive eavesdropper | **full** once both ephemerals are mixed (`ee`) | **yes for the handshake** (the responder contributes a fresh ephemeral) — but the **msg1 (0-RTT) payload is replayable** on its own, since nothing of the responder's contributes to it, and its asymmetric authentication is only the static–static `ss` DH, so it is **KCI-forgeable** by an attacker who holds the responder's private key *and* the PSK — as in `Kpsk0`, the PSK is what such an attacker additionally needs, not a repair of `ss`; both harden once msg2 lands. The PSK does **not** stop the replay: an attacker replays recorded ciphertext and needs no PSK knowledge | position 1 |
| **IK** | two messages (`-> e, es, s, ss` / `<- e, ee, se`) | **mutual** — responder authenticated to the initiator via `es`/`ss` (the DHs that bind the responder's static key); initiator authenticated to the responder via `ss` then `se` | encrypted to the recipient's known static key; the initiator's identity is hidden from a passive eavesdropper | **full** once both ephemerals are mixed (`ee`) | **yes for the handshake** (the responder contributes a fresh ephemeral) — but the **msg1 (0-RTT) payload is replayable** on its own, since nothing of the responder's contributes to it, and it is authenticated only by the static–static `ss` DH, so it is **KCI-forgeable**; both harden once msg2 lands | — |
| **NK** | two messages (`-> e, es` / `<- e, ee`) | **none for the initiator — it is anonymous** (no static key); the **responder is authenticated to the initiator** via the `es` DH that binds the responder's known static key | encrypted to the responder's known static key | **full** once both ephemerals are mixed (`ee`) | **yes for the handshake** (the responder contributes a fresh ephemeral) — but the **msg1 payload is replayable** on its own, for the same reason as `IK`'s; unlike `IK` it carries no sender authentication at all, so there is no KCI clause | — |
| **IX** | two messages (`-> e, s` / `<- e, ee, se, s, es`) | **mutual** — no pre-known statics: the initiator is authenticated to the responder via `se`, the responder to the initiator via `es`; both statics are sent in-handshake | payload encrypted after `ee`; **the initiator's static identity is sent in the clear in msg1 (before any DH) and is exposed to a passive eavesdropper**; the responder's static is sent in msg2 after `ee` and is encrypted | **full** once both ephemerals are mixed (`ee`) | **yes** (responder contributes a fresh ephemeral) | — |
| **XK** | three messages (`-> e, es` / `<- e, ee` / `-> s, se`) | **mutual** — the responder is authenticated to the initiator via the `es` DH that binds the responder's known static key; the initiator is authenticated to the responder via `se` | encrypted to the responder's known static key; **the initiator's static identity is sent encrypted in msg3 (after `ee`) and is hidden from a passive eavesdropper** | **full** once both ephemerals are mixed (`ee`) | **yes for the handshake** (the responder contributes a fresh ephemeral) — but the **msg1 payload is replayable** on its own, exactly as `NK`'s is, and likewise carries no sender authentication | — |
| **NN** | two messages (`-> e` / `<- e, ee`) | **none — both parties are anonymous** (no static keys); **no protection against an active man-in-the-middle** | only against a **passive** eavesdropper, and only from msg2 onward — there are no static keys, so a passive observer cannot read the traffic once `ee` keys the cipher, but an active MITM can impersonate either side. A payload declared on msg1 (`-> e`) closes **before any DH** and therefore travels **in cleartext**, readable by anyone | **full** once both ephemerals are mixed (`ee`) | **yes** (responder contributes a fresh ephemeral) | — |
| **XX** | three messages (`-> e` / `<- e, ee, s, es` / `-> s, se`) | **mutual** — no pre-known statics: the initiator is authenticated to the responder via `se`, the responder to the initiator via `es`; both statics are sent in-handshake | payload encrypted after `ee`; **both statics are sent encrypted (the responder's in msg2, the initiator's in msg3, both after `ee`), so both identities are hidden from a passive eavesdropper** | **full** once both ephemerals are mixed (`ee`) | **yes** (responder contributes a fresh ephemeral) | — |
| **X** | one message (`-> e, es, s, ss`) | sender's static key, **vulnerable to key-compromise impersonation** (auth rests on the static–static `ss` DH); the sender's static is sent **encrypted in-band** (after `es`), not pre-shared | encrypted to the recipient's known static key; **the sender's identity is hidden from a passive eavesdropper** (its static rides encrypted after `es`) | sender-side only (fresh ephemeral per message); **lost if the recipient's static key is compromised** | **no** (one-way) | — |
| **NX** | two messages (`-> e` / `<- e, ee, s, es`) | **responder only** — the initiator is anonymous (it has no static key); the responder is authenticated to the initiator via `es` | payload encrypted after `ee`; **the responder's static is sent encrypted in msg2, so it is hidden from a passive eavesdropper — but any anonymous initiator can ask for it**, since nothing gates the handshake | **full** once both ephemerals are mixed (`ee`) | **yes** (responder contributes a fresh ephemeral) | — |
| **XN** | three messages (`-> e` / `<- e, ee` / `-> s, se`) | **initiator only** — the responder is anonymous (it has no static key); the initiator is authenticated to the responder via `se` | payload encrypted after `ee`; the initiator's static is sent encrypted in msg3, so it is hidden from a passive eavesdropper — but it is **sent to a responder that was never authenticated**, and an active MITM can impersonate that responder outright | **full** once both ephemerals are mixed (`ee`) | **yes** (responder contributes a fresh ephemeral) | — |
| **KN** | two messages (`-> e` / `<- e, ee, se`), initiator's static pre-shared (`-> s`) | **initiator only** — authenticated via `se`; **the responder is never authenticated** | payload encrypted after `ee`, but the responder sends before it has evidence binding the initiator's ephemeral to the pre-shared static, so the responder-to-initiator direction has only **weak** forward secrecy until the responder receives a transport message; nothing identifying is transmitted, though an **active** attacker impersonating the initiator who later obtains a candidate for the initiator's *private* key can confirm it | **full** once both ephemerals are mixed (`ee`) | **yes** (responder contributes a fresh ephemeral) | — |
| **KK** | two messages (`-> e, es, ss` / `<- e, ee, se`), **both** statics pre-shared (`-> s`, `<- s`) | **mutual** — the responder via `es`/`ss`, the initiator via `ss` then `se`. The **msg1 (0-RTT) payload's** authentication rests on the static–static `ss` DH alone and is therefore **KCI-forgeable**; it hardens once msg2 lands | encrypted to the recipient's known static key; **nothing identifying is transmitted**, but a **passive** attacker can test candidate (responder private key, initiator public key) pairs against a recording | **full** once both ephemerals are mixed (`ee`) | **yes for the handshake** (the responder contributes a fresh ephemeral) — but the **msg1 (0-RTT) payload is replayable** on its own, exactly as `IK`'s is | — |
| **KX** | two messages (`-> e` / `<- e, ee, se, s, es`), initiator's static pre-shared (`-> s`) | **mutual** — the initiator via `se`, the responder via `es` | payload encrypted after `ee`; the responder's static is sent encrypted in msg2 but with only **weak** forward secrecy — the initiator's alleged ephemeral may have been forged by an active attacker, who could later compromise the **initiator's** static key, decrypt msg2, and learn which responder answered. The initiator's own pre-shared key carries `KN`'s active-attacker caveat | **full** once both ephemerals are mixed (`ee`) | **yes** (responder contributes a fresh ephemeral) | — |
| **IN** | two messages (`-> e, s` / `<- e, ee, se`) | **initiator only** — authenticated via `se`; **the responder is never authenticated** | payload encrypted after `ee`; **the initiator's static identity is sent in the clear in msg1 (before any DH) and is exposed to a passive eavesdropper** — the weakest identity exposure of any pattern this crate ships, shared with `IX`. The responder sends before it has evidence binding the initiator's ephemeral to the static it was just shown, so its own sends have only **weak** forward secrecy until it receives a transport message | **full** once both ephemerals are mixed (`ee`) | **yes** (responder contributes a fresh ephemeral) | — |

Notes:

- `N`, `K`, `Kpsk0`, and `X` are **one-way seals** (a single message, no response). They
  provide no replay protection and only sender-side forward secrecy; they are
  intended for encrypting data at rest to a known public key (for example, sealing a
  per-pair PSK to a device's own Secure Enclave key). Because there is no recipient
  ephemeral, compromise of the recipient's static private key exposes past payloads.
  The sender completes into a send-only `TransportSend` and the recipient into a
  receive-only `TransportRecv`: Noise §7.4's "the recipient must not send any
  messages using it" (the discarded second `CipherState`) is a type error, not
  a convention. (A recipient that replied would
  encrypt under keys the sender alone chose, and a replayed message would make it
  reuse key and nonce.)
- **Custom patterns.** `noise!` rejects — naming the offending token, or the
  pattern itself when the violation is a transport send — a pattern whose
  messages do not alternate starting with the initiator (Noise §7.1: "The first
  actual handshake message is sent from the initiator to the responder. The next
  message is sent from the responder, the next from the initiator, and so on in
  alternating fashion." — the one-way transports above take the sender to be the
  initiator; patterns are written in canonical form, `->` being the initiator, so a
  Bob-initiated spelling (Noise §7.2) is rejected and must be rewritten by hand —
  reverse every arrow, swap `es` with `se` — before use), or that breaks Noise §7.3
  rule 4 ("After performing a DH between a remote public key (either static or
  ephemeral) and the local static key, the local party must not call ENCRYPT()
  unless it has also performed a DH between its local ephemeral key and the remote
  public key.") or, for a pattern with a `psk`, Noise
  §9.3 ("A party may not send any encrypted data after it processes a "psk" token
  unless it has previously sent an ephemeral public key (an "e" token), either before
  or after the "psk" token."). Every classical pattern in the [Scope](#scope) table
  satisfies all three. The checks are at expansion only: classical handshakes are generated
  by `noise!`, and the `#[doc(hidden)]` engine functions it calls carry no semver
  promise and no run-time re-check.
- `X` is a **one-way, sender-authenticated seal with sender-identity hiding**. Like `K`
  it authenticates the sender via the static–static `ss` DH, but where `K` pre-shares
  *both* statics out of band, `X` pre-knows only the recipient's static (`<- s`) and
  transmits the **sender's** static **encrypted in-band** (after `es` keys the cipher),
  so the sender's identity is hidden from a passive eavesdropper. Its single message is
  the same token sequence as `IK`'s msg1 with no responder reply.
- `IK` and `IKpsk1` are the **interactive mutually-authenticated handshakes whose
  initiator already knows the responder's static key and sends its own in msg1**
  (`IKpsk1` layers a PSK on top of `IK`). Forward secrecy and replay resistance are
  established only after the second message (the `ee` DH).
- `NK` is an **interactive, responder-authenticated** handshake: the initiator is
  **anonymous** (it carries no static key), and only the responder is authenticated —
  to the initiator — via the `es` DH that binds the responder's known static key. Like
  the other interactive patterns, forward secrecy and replay resistance follow the
  second message (the `ee` DH).
- `IX` is an **interactive, mutually-authenticated** handshake with **no pre-messages**:
  neither party knows the other's static key in advance, so both transmit their statics
  *during* the handshake. The trade-off is identity privacy for the initiator — its
  static is sent in msg1 **before any DH runs, in the clear**, so a passive eavesdropper
  learns the initiator's identity (the responder's static, sent in msg2 after `ee`, is
  encrypted). Forward secrecy and replay resistance follow the second message (the `ee`
  DH). Among the classical patterns, use `IX` when neither side can pre-share the
  other's static and exposing the initiator's identity is acceptable; prefer `IK`
  when the responder's static is known in advance and initiator identity privacy
  matters.
- `XK` is an **interactive, mutually-authenticated, three-message** handshake with strong
  **initiator-identity privacy**. The initiator pre-knows the responder's static (pre-message
  `<- s`) and authenticates the responder early via the `es` DH; the initiator's own static is
  transmitted **encrypted in msg3, after `ee` keys the cipher**, so it is hidden from a passive
  eavesdropper, and is authenticated via `se`. Compared with `IK` (which sends the initiator's
  static in msg1), `XK` spends an extra round trip to give the initiator's identity full
  forward-secret confidentiality. Forward secrecy and replay resistance follow the second
  message (the `ee` DH).
- `NN` is the **unauthenticated** interactive handshake: **both parties are anonymous**
  (there are no static keys and no pre-messages), so it provides **no authentication of
  either side and no protection against an active man-in-the-middle** — an attacker who
  sits on the wire can complete a separate handshake with each party and relay traffic.
  Confidentiality holds **only against a passive eavesdropper**; forward secrecy and
  replay resistance follow the second message (the `ee` DH). Use `NN` only when an
  authenticated pattern is genuinely impossible, or layer authentication above it —
  as with `pqNN`.
- `XX` is classical Noise's **interactive, mutually-authenticated, three-message**
  handshake with **no pre-messages**: neither party knows the other's static key in
  advance, so both transmit their statics *during* the handshake. Unlike `IX`, **both** statics are sent
  **encrypted** — the responder's in msg2 and the initiator's in msg3, each **after `ee`
  keys the cipher** — so **both identities are hidden from a passive eavesdropper**. The
  initiator is authenticated to the responder via `se` and the responder to the initiator
  via `es`. Forward secrecy and replay resistance follow the second message (the `ee` DH).
  Among the classical patterns, prefer `XX` over `IX` when initiator identity privacy
  matters and neither side can pre-share the other's static; prefer `IK`/`XK` when the
  responder's static is known in advance.
- A PSK (`Kpsk0`, `IKpsk1`) is an **additional** authentication and confidentiality
  factor layered on top of the asymmetric authentication — not a replacement for it.

- `NX` and `XN` are the **half-authenticated** `XX` variants: one side has no static
  key at all. In `NX` the **initiator** is unauthenticated, so any anonymous caller can
  make the responder identify itself; in `XN` the **responder** is unauthenticated, so
  the initiator hands over its identity without knowing who received it. Both are
  therefore vulnerable to an active man-in-the-middle **impersonating the anonymous
  side** — the authenticated half is genuinely authenticated, the other half is not
  there to be.

- `KN`, `KK` and `KX` **pre-share the initiator's static** (`-> s`), which means it is
  never transmitted — **not** that it is private. The specification distinguishes two
  cases here and so should we. For `KN` and `KX` it is an **active** attacker: one who
  impersonates the initiator without holding its private key and later obtains a
  candidate for that **private** key can confirm the guess. For `KK` it is a
  **passive** attacker: one who records a handshake can test candidate **(responder
  private key, initiator public key) pairs**. Different attacker, different secret.

- `KK` is a **zero-RTT** pattern: like `IK` and `IKpsk1`, its first message already
  carries an encrypted, sender-authenticated payload (`NK` and `XK` encrypt their msg1
  payload too, but with no sender authentication at all). That payload is both
  **KCI-vulnerable** (its authentication is the static–static `ss` DH, forgeable by
  anyone holding the responder's private key) and **replayable** (nothing of the
  responder's contributes to msg1). This is the same warning the one-way `K` row
  carries, for the same reason. It applies to `IK`'s msg1 payload too, and to
  `IKpsk1`'s, where a forger also needs the PSK. Both properties harden once msg2 lands.

- **The `K`/`I` responder caveat.** For every pattern whose name begins with `K` or
  `I` — `KN`, `KK`, `KX`, `IN`, `IK`, `IKpsk1` and `IX` — the
  responder is only guaranteed **weak** forward secrecy for the transport messages it
  sends until it receives a transport message from the initiator. The initiator's
  static is either pre-shared or arrives early, so the responder starts sending before
  it has evidence binding the initiator's ephemeral to a key it has verified. It does
  **not** apply to the one-way `K`/`Kpsk0`, whose responder never sends.

## Side-channel posture (per backend)

### Software P-256 (default P-256 backend, all platforms)

**`hiss` makes no constant-time claim for the software P-256 backend on this
release.** Earlier releases claimed constant-time secret-scalar point
multiplication here. That claim is withdrawn: this release requires `eccoxide`
0.6.0, and the claim is not carried over to it. See the first caveat below.

Every **secret-scalar point multiplication** — key generation (`public()`), ECDH
(`dh()`), and the ECDSA signing nonce's `k·G` — runs in the underlying `eccoxide`
curve library: a fixed-base comb (`mul_base`) for base-point multiplies and a
fixed-window algorithm (`scale_am3_ct`) for variable-base multiplies.

Who is concerned: callers of the software NIST-curve backend — `EphemeralOnly`
and the software private-key types, for P-256 here and for P-384 and P-521
below. The Secure Enclave P-256 path does not use `eccoxide` for any private-key
operation.

Honest caveats:

- **`eccoxide` 0.6.0 is required, and the earlier claim is not carried over to
  it.** `eccoxide` 0.5.1 replaced the modular inversion with a batched
  Bernstein–Yang (safegcd) one. Its source selected with masks, but at opt-level 3
  — cargo's default release profile — the compiled code branched on the sign of
  secret-derived values, 48 times per inversion (observed on aarch64, x86_64 and
  wasm32). `hiss` reaches the field inversion with the secret-derived `Z`
  coordinate at the end of every P-256 point multiplication and with the ECDSA
  nonce. X25519 and X448 were not affected. Releases 0.4.3 to 0.5.2 excluded
  `eccoxide` 0.5.1 for this reason, and no `hiss` release has resolved it: this
  release requires `>=0.6.0, <0.7`. `eccoxide` 0.6.0 changes that inversion again;
  its changelog says "Safegcd: use Choice/CtSelect instead of hand-rolled
  masking". That describes its source; the source of 0.5.1 read as
  constant-time. This document records no reading of the code a compiler produces
  from 0.6.0, so the claim stays withdrawn.
- **Timing behaviour is an upstream property.** `hiss` does not implement or
  independently verify constant-time behaviour; what this backend has is whatever
  the `eccoxide` release a build resolves has. Nothing said here can be stronger
  than that upstream code.
- **The fixed-base comb relies on `eccoxide`'s `table` feature** (enabled by default
  in this crate's `eccoxide` dependency). Without it the fixed-base multiply is still
  correct, just not the precomputed comb — a performance difference.
- **Signing and point multiplication both invert secret-derived values.** ECDSA
  signing performs a secret-scalar modular inversion (`k⁻¹`) and scalar arithmetic,
  and every point multiplication ends with a projective-to-affine conversion that
  inverts the secret-derived `Z` coordinate. In `eccoxide` 0.5.1 both were the
  inversion of the first caveat, which 0.6.0 changes again. `eccoxide`'s
  underlying field arithmetic is **not** independently verified here.
- **Verification is intentionally variable-time.** ECDSA signature *verification*
  computes `u1·G + u2·Q`. The `u2·Q` term uses a variable-time multiply
  (`mul_vartime`); the generator term `u1·G` reuses the fixed-base comb (`mul_base`)
  only because it is the fastest route for `G`. Every input on the verify path —
  public key, signature, message hash — is public, so this is safe and faster; no
  secret is involved.

### Software P-384 and P-521 (all platforms)

Both are software-only, and go through the same `hiss` code as P-256's key
agreement, over `eccoxide`'s `secp384r1` and `secp521r1`: `public()` uses
its fixed-base comb (`mul_base`) and `dh()` its fixed-window variable-base
multiplication, and the private key is held, decoded and wiped as P-256's is
(see [Secret handling and zeroization](#secret-handling-and-zeroization)).

`hiss` makes no constant-time claim for either curve, on this release as on
earlier ones. What the P-256 section above says of the inversion holds for these
curves too: `eccoxide` 0.5.1 changed the inversion of every field, 0.6.0 changes
it again, and `public()` and `dh()` on these curves end with the same
projective-to-affine conversion as P-256's. In `eccoxide` 0.6.0 the P-384 field
multiplication and squaring are hand-written for that prime (its `p384r1`
feature turns them on); the P-384 vectors under
[Validated test vectors](#validated-test-vectors) run on them.

### Apple Secure Enclave (macOS/iOS, opt-in)

P-256 static private keys are generated **inside the Secure Enclave** and stored in
the Data Protection Keychain as non-exportable key references; the private key bytes
never leave the hardware. Side-channel resistance for those operations is the
platform's responsibility.

Honest caveats:

- **Ed25519 is not enclave-backed.** The Secure Enclave has no Ed25519 support, so
  Ed25519 signing is performed in **software** (via `cryptoxide`). For the Enclave
  provider, only the Ed25519 *seed's at-rest storage* is hardware-protected: the seed
  is sealed (Noise-`N` to the device's Secure-Enclave P-256 key) into a 129-byte
  envelope and stored as a Data Protection Keychain item, identically on macOS and
  iOS. Protection of that item is `AccessibleAfterFirstUnlockThisDeviceOnly` — i.e. device
  first-unlock, **not** a per-use biometric prompt.
- **No Secure Enclave path is exercised in CI.** Every test that reaches a real
  Enclave key is kept from running. Three unit tests are marked `#[ignore]`: the
  Ed25519 seed's Keychain seal/store/load round-trip and the persistent P-256 key's
  generate/load/sign/delete round-trip (both need a codesigned binary with the
  keychain entitlement and real Secure Enclave hardware), and signing with a
  non-persisted Enclave key (needs the hardware). The `AppleSecureEnclave` usage
  doctest is `no_run`: compiled, never executed. What CI does run on macOS is the software-backed `SecKey` paths
  (ephemeral sign and ECDH, cross-checked against the software P-256 backend), the
  shape of the Data Protection Keychain queries, and the Noise-`N` seal itself over
  software keys.

### Ed25519 (software)

Ed25519 signing and verification are delegated to `cryptoxide`. `hiss` does not add an
independent constant-time audit of that implementation.

## Validated test vectors

The crypto and protocol layers are pinned against the following corpora, run as
in-tree tests. The vector files these rows cite live in the repository, under
`tests/vectors/`, and are not part of the published crate: run those tests from a clone
of the repository. On the crate as downloaded from crates.io, `cargo test` still passes,
but each test that reads one of those files reports that its vectors are not published
and checks nothing. The values pinned in the source (RFC 6979, RFC 5903, NIST ECC CDH
P-256, the SHA-2, HMAC and BLAKE2s rows, the ML-DSA accumulated test), the round
trips, the P-384 and P-521 regression locks and the negative / boundary sweeps still run
and check there; the `pqN` regression lock and its tamper sweep read
`tests/vectors/pqnoise/pqn_hiss.json` and check nothing there.

| Suite | Count / scope | Source & format |
|-------|---------------|-----------------|
| Wycheproof ECDSA (secp256r1, SHA-256) | **484** vectors | Project Wycheproof, DER/ASN.1; every vector decoded and verified |
| Wycheproof ECDH (secp256r1) | **355** vectors | Project Wycheproof, `ecpoint` encoding |
| Wycheproof AES-GCM (AES-256, 96-bit nonce, 128-bit tag) | **66** vectors (39 valid, 27 invalid) | Project Wycheproof `aes_gcm_test.json`, the subset matching Noise §12.4's parameters, run against the primitive; ciphertext **and** tag pinned on every valid vector, every invalid one rejected. No truncated-tag vectors exist at the pin — truncation and single-bit tag flips are covered by bespoke tests in `src/noise/cipher.rs` |
| Wycheproof HKDF-SHA-512 | the **72** vectors with an output of at most 64 bytes, of 83 | Project Wycheproof `hkdf_sha512_test.json`, same pinned commit, run against the two-HMAC HKDF core of `provider::Hedged`, which computes the first output block only; the other 11 need more and are not run |
| RFC 6979 deterministic ECDSA | Appendix A.2.5 (P-256/SHA-256) KAT | RFC 6979; raw `(r, s)` pinned for `"sample"` and `"test"` |
| NIST ECC CDH | P-256 `Count=0` | NIST CAVP ECDH vector |
| Wycheproof ECDH (secp384r1, secp521r1) | **790** and **661** vectors | Project Wycheproof, `ecpoint` encoding, same pinned commit; every `acceptable` vector decided explicitly |
| RFC 5903 ECDH | §8.2 (P-384) and §8.3 (P-521) | RFC 5903; both public keys and the shared secret, both directions |
| NIST ECC CDH (P-384, P-521) | all **25** vectors per curve | NIST CAVP `KAS_ECC_CDH_PrimitiveTest.txt`, vendored excerpt (`tests/vectors/cavp/`) |
| Wycheproof ML-KEM (ML-KEM-768, ML-KEM-1024) | **1137** vectors: key generation from the seed (200), encapsulation (534, including 268 malformed or unreduced public keys rejected), decapsulation with a seed-format key (403, including bit-flipped and malleated ciphertexts, and 80 wrong-length inputs) | Project Wycheproof, verbatim files at one pinned commit. **1097** are replayed through `hiss`'s API, pinning every field a vector carries (expanded decapsulation key, public key, ciphertext, shared secret) and deciding every invalid one explicitly; the other **40** are wrong-length private keys, which the API's fixed-size seed cannot express (`tests/vectors/mlkem/`) |
| NIST ACVP ML-KEM (ML-KEM-768, ML-KEM-1024) | **220** vectors: key generation (50), encapsulation (100), encapsulation-key check (40), seed-format decapsulation (30) | NIST ACVP-Server `internalProjection.json`, filtered by a committed script to the groups `hiss`'s API can replay (`tests/vectors/mlkem/`) |
| NIST ACVP ML-DSA (ML-DSA-87, ML-DSA-65) | **140** vectors: key generation from a seed (50; also replayed through a generator that returns the vector's seed, through the public key-generation path and through `MlDsaSigner`), signing from a seed, pure, deterministic and hedged (15 each per set), and verification, pure (30) | NIST ACVP-Server `internalProjection.json`, filtered at one pinned commit by a committed script that keeps whole test groups and edits no test case. These vectors' contexts differ per vector, so signing and verification are replayed through two crate-private entry points that take the context as an argument; three of the hedged signing vectors per set are also replayed through the public signing path (`MlDsaSigner`) |
| Wycheproof ML-DSA (ML-DSA-87, ML-DSA-65) | verification **241** and **210**, sign-from-seed **96** and **105** | Project Wycheproof, verbatim at one pinned commit: wrong lengths, norm violations, invalid hint encodings, modified signatures, boundary cases. The verification vectors are replayed through the public `from_bytes` and `verify`, and the sign-from-seed vectors through the public signing path (`MlDsaSigner`), except the cases whose 256-byte context no domain type can carry (five per set in the verification files, one per set in the signing files), which go through the crate-private entry points. The 17 signing cases per set that carry only `μ` are not replayed; this crate has no such entry. The three per set with a wrong seed length cannot be expressed through the public API, whose seed is a 32-byte array |
| C2SP/CCTV accumulated ML-DSA (ML-DSA-87, ML-DSA-65) | 100 iterations per set under `cargo test`; 10,000 as an ignored test, run by hand | keys from a published seed stream, each public key and each deterministic signature of the empty message (through `MlDsaSigner`) folded into one published 32-byte value, pinned in the source. The same source's accumulated value for ML-DSA's internal field operations is not replayed: this crate's API does not reach those functions |
| Noise handshake KATs (**P-256 / BLAKE2b**) | all **seventeen** patterns | frozen, replayed byte-for-byte (handshake ciphertexts + handshake hash + transport) |
| Noise handshake KATs (**P-256 / SHA-256**) | patterns `N` / `IKpsk1` / `XX` | frozen, replayed byte-for-byte |
| Noise handshake KATs (**P-256 / SHA-384**) | patterns `N` / `IKpsk1` / `XX` | frozen, replayed byte-for-byte; generated by `snow` through a SHA-384 adapter written in `hiss-interop` — snow does not ship SHA-384 and its name parser refuses `SHA384`; the name and the lengths are `hiss`'s choice |
| Noise handshake KATs, **third-party** (`cacophony`) | 20 patterns — the seventeen supported ones plus three test-only `psk` placements (`NNpsk0`/`NNpsk2`/`XXpsk3`, declared with `noise!` to exercise the macro's `psk` token at every position; not supported patterns, see [Scope](#scope)) — × {`25519`, `448`} × {ChaChaPoly, AESGCM} × {BLAKE2b, BLAKE2s, SHA256, SHA512} — **320** vectors | frozen, replayed byte-for-byte (handshake ciphertexts + recovered payloads + revealed statics + handshake hash + every transport message); **every pattern additionally replayed in the responder role** on all sixteen suites — 320 initiator + 320 responder replays, plus the staged `IK` and `IKpsk1` responder reads per suite = **672** tests. The sixteen interactive patterns (the thirteen supported plus the three test-only placements) pin responder-written bytes; the four one-way patterns have no responder write, so theirs pin the recipient read path and its transport receives. For `AESGCM` these replays are what pin the §12.4 big-endian nonce, which is byte-identical to a little-endian one at counter 0 and first differs at counter 1. The four three-message patterns (`XK`, `XX`, `XN`, `XXpsk3`) reach counter 1 inside the handshake (msg3's `s` is encrypted under it), so their handshake bytes already pin it; for the other sixteen it is the transport replays that do, at the second transport message for the one-way patterns and the third for the two-message interactive ones, whose senders alternate. See `tests/vectors/cacophony/PROVENANCE.md` |
| FIPS 180-4 SHA-256 digests | `""`, `"abc"`, the 448-bit message | NIST, pinned as hex |
| RFC 4231 HMAC-SHA-256 | cases 1, 2, 3, 6 | RFC 4231 §4, pinned as hex |
| FIPS 180-4 SHA-384 digests | `""`, `"abc"`, the 896-bit message | NIST, pinned as hex |
| RFC 4231 HMAC-SHA-384 | cases 1–7 (case 5 on its 128-bit truncation) | RFC 4231 §4, pinned as hex |
| FIPS 180-4 SHA-512 digests | `""`, `"abc"`, the 896-bit message | NIST, pinned as hex |
| RFC 4231 HMAC-SHA-512 | cases 1, 2, 3, 6 | RFC 4231 §4, pinned as hex |
| RFC 7693 BLAKE2s digest | `"abc"` | RFC 7693 Appendix B, pinned as hex |
| HMAC-BLAKE2s | RFC 4231 inputs 1, 2, 3, 6 | **not** standards-body vectors — none exist for HMAC-BLAKE2; cross-generated and agreed by two implementations independent of `cryptoxide` |
| Noise interop, **X25519** | patterns `N` / `IK` / `XX` | byte-for-byte agreement with `snow`, live (unfrozen). Runs in **`hiss-interop`** — a monthly cron, pushes to `main`, plus `workflow_dispatch` — **not** under `cargo test` and not a release gate |
| Noise interop, **X25519 × AESGCM** | patterns `N` / `NN` / `XX` / `IK` / `Kpsk0` × the specification's four hashes × both role assignments | byte-for-byte agreement with `snow`'s RustCrypto AES-GCM, live (unfrozen), four transport messages per direction so the nonce counter passes 0 in every pattern shape. Same `hiss-interop` schedule — not a release gate |
| Noise round-trip, **X448** | pattern `XX` | hiss↔hiss self round-trip; `snow` has no `448` resolver, so no live interop is possible |
| Noise round-trip, **P-384** and **P-521** | `XX`, `IK` and `IKpsk1` (staged read), `IN`, `N` (with a tamper sweep) | hiss↔hiss; no other Noise implementation is known to speak these curves |
| Noise regression lock, **P-384** and **P-521** | `N`, `IK`, `XX` | handshake hash and first transport message, pinned from **`hiss`'s own output** with fixed keys — a lock on the wire format, not conformance |
| PQNoise handshake KATs, **third-party** (clatter 2.3.0) | **52** vectors: the 13 `hiss` patterns clatter also implements × {`MLKEM768_ChaChaPoly_SHA256`, `MLKEM1024_AESGCM_SHA512`, the README Quickstart's `MLKEM768_ChaChaPoly_BLAKE2b`} (39), plus `pqIKpsk1` over the other 13 suites | `tests/vectors/pqnoise/clatter.json`, generated by clatter 2.3.0 alone (both parties clatter, scripted coins; `hiss` took no part), frozen, and replayed byte-for-byte **in both roles** by `tests/pqnoise_kat.rs` on every `cargo test` in the repository (handshake messages + handshake hash + transport records). Agreement with one implementation, not conformance: no standard PQNoise and no standards-body vectors exist. See `tests/vectors/pqnoise/PROVENANCE.md` |
| PQNoise handshake KATs over **SHA-384** (clatter 2.3.0) | **26** vectors: the 13 shared patterns × {`MLKEM768_ChaChaPoly_SHA384`, `MLKEM1024_AESGCM_SHA384`} | `tests/vectors/pqnoise/clatter_sha384.json`, generated by clatter (both parties) through a SHA-384 adapter written in `hiss-interop` (clatter does not ship SHA-384), replayed in both roles. Agreement with one implementation given the same choices, not conformance |
| PQNoise handshake KATs, go-clatter | **2** vectors (`pqIK`, `pqXX`, ML-KEM-768) | go-clatter's published vectors, vendored verbatim and replayed in both roles. go-clatter generated them from Rust clatter 2.2.0: the same lineage as `clatter.json`, **not** independent of it |
| PQNoise regression lock, `pqN` | **5** vectors (five suites) | `tests/vectors/pqnoise/pqn_hiss.json`, **`hiss`'s own output** — clatter has no `pqN`, so these bytes have been compared with no other implementation. A lock on the wire format, not conformance; `tests/pqnoise_kat.rs` adds a tamper sweep over it |
| `Hedged` derivation vectors and handshake lock | a few derivation rows covering each purpose, a zero and a non-zero offset, context and binding, and the binding chain over both parameter sets; `pqIKpsk1` through `HedgedKem` over both parameter sets, messages pinned by digest | **`hiss`'s own output**, lib unit tests under `cargo test`; the derivation rows were checked once by a computation that does not use `cryptoxide`, recorded beside them. A lock on the derivation, not conformance: no other implementation of this construction is known |
| PQNoise interop, **clatter 2.3.0** | the 13 patterns clatter also implements × ML-KEM-768/1024 × both ciphers × the specification's four hashes × both role assignments — 416 runs; plus two suites over SHA-384 through an adapter (see the SHA-384 interop row) | byte-for-byte agreement with clatter, live (unfrozen): every handshake message, four transport records and the handshake hash. Same `hiss-interop` schedule — **not** under `cargo test` and not a release gate |
| Noise interop over **SHA-384** (snow, clatter) | snow: `XX` (both roles) and `IKpsk1` over X25519, `N` over P-256; clatter: the 13 shared PQNoise patterns × two suites × both roles, and one protocol name longer than 48 bytes | live, through SHA-384 adapters; same `hiss-interop` schedule, not a release gate |
| Negative / boundary sweeps | eleven patterns (`N`, `K`, `Kpsk0`, `IKpsk1`, `IK`, `NK`, `IX`, `XK`, `NN`, `XX`, `X`) over P-256 / ChaChaPoly / BLAKE2b, deterministic | every-byte tamper of every handshake message; on an `N` transport, every-byte ciphertext tamper, replay and out-of-order; `Kpsk0` wrong-PSK; a non-canonical ephemeral or static encoding → all rejected. The other six patterns (`NX`, `XN`, `KN`, `KK`, `KX`, `IN`) are not swept. Truncated and over-length handshake messages are no longer swept at run time: `read_message_N` takes `&[u8; MSGn_SIZE]`, so a wrong-length buffer is a compile error, pinned by a `compile_fail` doctest on `noise!` |

The Wycheproof corpora are third-party authoritative. The negative sweeps are
generated deterministically (each driver runs a genuine handshake that must complete
first, so the tests are non-vacuous).

> **Provenance of the Noise KATs (read this).** The frozen handshake corpora here
> are not equally strong.
>
> The **P-256** corpora — BLAKE2b, SHA-256 and SHA-384 — are **"agreement with
> snow"** (SHA-384 through an adapter written in `hiss-interop`, which drives
> snow outside the surface it supports: snow does not ship SHA-384 and its name
> parser refuses `SHA384`): they assert byte-for-byte equality with the
> [snow](https://crates.io/crates/snow)
> reference implementation, not with a standards body. That is unavoidable rather
> than lazy: P-256 is **not** a curve in the Noise specification, so no third-party
> P-256 Noise vectors exist anywhere. A latent bug shared with snow would not be
> caught by them. They are regenerated by the `#[ignore]` generators in
> `hiss-interop`; the procedure, and the additions-only discipline that governs
> the resulting diff, are in `hiss-interop/README.md`.
>
> The **`cacophony`** corpus is third-party: 320 frozen vectors over `25519` and
> `448`, both ciphers, from a community corpus neither `hiss` nor `snow` produced, acquired from
> `snow`'s package and verified byte-identical to the copy in the Cacophony Haskell
> implementation's own repository. The assertions are stricter than `snow`'s own
> harness, which does not even deserialize the `handshake_hash` field. For **X448**
> this is the only cross-implementation check that exists at all: `snow`'s default
> resolver returns `None` for `448`, so `snow` skips every `448` vector it ships.
>
> Scope that claim honestly: these are **third-party relative to `snow`**, not
> standards-body vectors. `hiss` did not audit the Cacophony implementation and its
> generation was not reviewed here. What they buy is agreement with a *second,
> independent* implementation. `tests/vectors/cacophony/PROVENANCE.md` records the
> pins, the filter and the licence chain.
>
> Residual: apart from the staged `IK` / `IKpsk1` responder reads, these replays call
> only the plain readers; the `read_message_N_with` per-peer-PSK and
> verification-closure variants are never exercised against third-party vectors.
>
> The **PQNoise** corpus is agreement with **one** implementation, clatter 2.3.0,
> which generated `clatter.json` with no part played by `hiss`;
> `clatter_sha384.json` is agreement with the same implementation over SHA-384,
> which clatter does not ship: clatter drove both parties through a SHA-384
> adapter (RustCrypto `sha2` behind clatter's `Hash` trait) written in
> `hiss-interop`, so the name and the lengths are `hiss`'s choice; go-clatter's two
> published vectors come from the same code line and add no independence. There
> is no PQNoise standard to conform to (see
> [PQNoise handshakes](#pqnoise-handshakes) above). `pqN` is not covered by
> either: clatter has no `pqN`, and its five vectors are `hiss`'s own output, a
> regression lock and nothing more.
>
> The primitives underneath are separately anchored: the SHA-256, SHA-384,
> SHA-512 and BLAKE2s rows above are NIST / RFC 4231 / RFC 7693 vectors — except
> HMAC-BLAKE2s, for which **no standards body publishes vectors at all**. RFC
> 7693 defines no HMAC and Wycheproof ships no HMAC-BLAKE2 file, so those four
> values are cross-generated and agreed by two implementations independent of
> `cryptoxide`. They are not presented as standards-body vectors. The stronger
> check on that path is the `cacophony` corpus, which runs `Blake2s::hmac` on
> every `mix_key` of its 80 BLAKE2s vectors — each replayed in both roles —
> against an implementation `hiss` did not write.

## Signature malleability and encoding

- **Deterministic nonces (software backend).** Software P-256 ECDSA signing uses
  **RFC 6979** deterministic nonces (HMAC-SHA256 DRBG); no randomness is involved in
  signing, eliminating the catastrophic private-key leak from nonce reuse or a biased
  RNG.
- **Low-S on signing (software backend).** Signatures produced by the software backend
  are normalized to the canonical **low-S** form (`s = min(s, n − s)`), so that backend
  never emits a malleable high-S signature.
- **The Apple Secure Enclave path is neither.** P-256 signatures from
  `AppleSecureEnclave` are produced by Apple's Security framework, which derives its
  own per-signature nonce: signing the same message twice yields two different
  signatures, and `hiss` decodes the DER it returns without normalizing `s`, so a
  high-S signature can be emitted on that path. Both are properties of the platform
  implementation, which `hiss` does not control.
- **Verification accepts high-S.** Verification follows standard ECDSA and accepts
  both low-S and high-S encodings (matching the Wycheproof `valid` expectations). A
  caller that needs strict low-S on *inbound* signatures must enforce it itself.
- **Strict DER (Apple path only).** When parsing DER signatures produced by Apple's
  Security framework, the ASN.1 reader is strict: it rejects long-form/indefinite
  lengths, non-minimal integer encodings, trailing data, and negative `r`/`s` (per
  X.690 §8.3.2). The pure-software P-256 path uses the fixed 64-byte `r‖s`
  representation and does not parse DER at all.
- **ML-DSA** signatures are FIPS 204 `sigEncode` byte strings of fixed
  length (4627 bytes for ML-DSA-87, 3309 for ML-DSA-65); another length is
  refused before verification. A signature whose hint encoding is not the
  canonical one is rejected, as FIPS 204 requires for the strong
  unforgeability ML-DSA is designed to have (Appendix D); the Wycheproof
  `InvalidHintsEncoding` cases pin it.
  Signing with `MlDsaSigner` is hedged: with a working generator, signing
  the same message twice yields different signatures, and both verify.
  A context separates signatures by its bytes: two domain types with the
  same bytes are one domain, and a key is not bound to a domain.

## Randomness requirements

`hiss`'s software backend **pulls in no entropy source of its own.** `getrandom` is
not a runtime dependency of the published crate.

- The software providers, `EphemeralOnly<R>` and `MlDsaSigner<R>`, each own a
  **caller-supplied** `R: CryptoRng` (`rand_core` 0.10, re-exported as
  `hiss::rand_core`).
  **You must supply a cryptographically secure RNG.**
- With `rand` 0.10, `SysRng` — the system source — is fallible (`TryRng`, with
  `Error = SysError`) and so does **not** implement the infallible `CryptoRng`
  the bound wants. There are two ways to meet it. Wrap the system source,
  `hiss::rand_core::UnwrapErr(SysRng)`: every draw reads the system, and a
  failure of the system source is a panic. Or seed a CSPRNG from it once, e.g.
  `rand::make_rng::<StdRng>()`. A generator seeded once keeps its state in the
  process: a forked child, a restored snapshot or a cloned image continues from
  that state and draws the same values again, and a party that draws the same
  values again has no protection from `hiss` (`docs/pqnoise.md`, § Randomness: a
  state that repeats). Where a process can be forked, use the wrapped system
  source, or reseed in the child; that is for the generator only (see
  [Adversary](#adversary)). Where its image can be restored or cloned, the
  wrapped system source is as fresh as the operating system's generator is after
  the event, which `hiss` cannot check.
- `hiss::provider::Hedged` mixes a secret the device keeps into every
  draw, so that system randomness an attacker predicts or later learns
  does not reveal a coin, and `hiss::provider::HedgedKem` tells it
  which key each encapsulation coin is for. Both are opt-in and
  unreviewed. Neither protects a party whose whole state repeats. See
  their documentation and `docs/pqnoise.md`, § Randomness: a state
  that repeats and § Randomness: hardening the generator. `Hedged`
  needs the system read at every draw: give it `UnwrapErr(SysRng)`,
  never a generator seeded earlier. It cannot reach
  `AppleSecureEnclave`, which takes no caller generator.
- P-256 key generation **rejection-samples** the secret scalar into `[1, n−1]`. On a
  broken RNG it fails with a typed `ScalarSamplingFailed` error after a bounded number
  of retries (per-iteration miss probability `< 2⁻³²`) rather than returning a biased
  key. (With a sound CSPRNG this path is effectively unreachable.) P-384 and P-521 do
  the same; P-521 first clears the top seven bits of its 66-byte draw, since its order
  is 521 bits.
- ML-KEM key generation through `EphemeralOnly` draws the seed halves `d` then `z`
  (32 bytes each) and encapsulation draws `m` (32 bytes); nothing is rejected or
  retried. FIPS 203 §3.3 asks for a random bit generator with a security strength of
  at least 192 bits for ML-KEM-768 and 256 bits for ML-KEM-1024. The peer that
  decapsulates recovers `m`, so every encapsulation discloses raw RNG output to that
  peer: the RNG must be one whose outputs reveal nothing about its state or its other
  outputs. The pairwise consistency test run on a new static key draws nothing.
- ML-DSA through `MlDsaSigner` draws the 32-byte seed at key generation and
  32 bytes for each signature; nothing is retried from the generator, and
  the pairwise consistency test draws nothing. FIPS 204 §3.6.1 asks, for the
  seed, a random bit generator with a security strength of at least 256 bits
  for ML-DSA-87 and 192 bits for ML-DSA-65. The bytes drawn for a signature
  are not part of the signature's encoding; they enter it only through a
  hash together with a secret value of the private key (FIPS 204 Algorithm
  7, line 7). There is no deterministic signing in the API. If the generator
  panics during a draw, that call unwinds; every later signing or
  key-generation call on this signer, and `into_inner`, returns
  `Error::GeneratorPoisoned`, and the generator is not called again.
- `Psk::generate` is **infallible**: any 32 random bytes form a valid PSK, so there is
  no error path to surface.
- The Apple Secure Enclave provider is the exception: it takes **no** caller RNG. Its
  P-256 keys are generated by Apple's Security framework (inside the enclave for static
  keys, as a software `SecKey` for handshake ephemerals) and its Ed25519 seeds are drawn
  from `SecRandomCopyBytes`. On that backend the platform generator is the entropy
  source, and its soundness is the platform's responsibility.

## Secret handling and zeroization

Primary secret types are wiped on drop using volatile writes followed by a
best-effort compiler fence:

- Software private keys — P-256, P-384, P-521, X25519, X448 and Ed25519 (seed and
  cached keypair).
  An Apple Secure Enclave P-256 key is a `SecKey` handle with nothing for `hiss` to
  wipe: an enclave key's scalar never enters process memory, and the provider's
  handshake ephemerals are software `SecKey`s whose scalar lives in Security-framework
  memory that `hiss` cannot reach
- `Psk`
- `provider::HedgedSeed`: the device seed, in one heap allocation
  shared by every `Hedged` made from it, wiped when its last holder is
  dropped. Inside `provider::Hedged`: the buffers `hiss` owns for each
  block (the 32 bytes read from the entropy source, the extracted key,
  the expanded output), wiped once the block is computed, and the
  context digest, wiped on drop.
- `SharedSecret`
- `CipherState` (the AEAD key) — including the cipher's **expanded** key, which
  `Cipher::Key` requires each implementation to scrub on drop. The nonce counter is not
  secret; it is reset with an ordinary store, not a volatile one
- `SymmetricState` (chaining key; handshake mix/`split` intermediates are wiped inline)
- The datagram receive ratchet's current and previous epoch keys
- The RFC 6979 HMAC-DRBG state (`K`, `V`) behind software P-256 ECDSA signing — wiped
  when signing returns, since the accepted `V` is the signature's nonce
- ML-KEM-768 and ML-KEM-1024 private keys — the 64-byte seed, and the expanded
  decapsulation key built from it as `cryptoxide` returns it, which are copied straight
  into the key's own heap allocation and wiped before that allocation is freed (a
  `duplicate` of a key copies both from that allocation straight into one of its own,
  wiped the same way when the duplicate is dropped); the coins `hiss` draws (`d ‖ z` for
  key generation, `m` for encapsulation), wiped as soon as the operation returns or
  unwinds; the key pair, ciphertext and shared secret `cryptoxide` returns, wiped in
  place once copied; the shared secrets (as `SharedSecret`); and the values of the
  pairwise consistency test. A static key reused across handshakes stays in memory until
  every unfinished handshake that holds it completes or is dropped, whatever the caller
  does with its own copy: each `duplicate` is wiped when its handshake drops it, and a key
  shared through `provider::SharedKem` is wiped once, when its last holder is dropped
- ML-DSA-87 and ML-DSA-65 private keys — the 32-byte seed and the expanded
  signing key built from it, copied straight into the key's own heap
  allocation and wiped before that allocation is freed (a `duplicate` the
  same way); the seed and per-signature buffers `hiss` draws into, wiped
  when the operation returns or unwinds; and the signing key `cryptoxide`
  returns, wiped in place once copied

**The live AES-GCM key schedule is wiped by `hiss`, not left to `cryptoxide`.** Since
0.4.0 the `Cipher` trait holds an expanded key for the life of a session, so for
`AesGcm` the AES-256 round keys and the GHASH subkey are a long-lived struct field
rather than a per-call stack value — and the first two AES-256 round keys *are* the
Noise key verbatim. `cryptoxide` does zero them in its own `Drop` impls, but with
ordinary stores: built under fat LTO, every one of those stores is absent from the
disassembly, because the compiler is entitled to drop a write to storage that is about
to be released. `AesGcmKey`'s destructor therefore runs `cryptoxide`'s and then wipes
the bytes itself with the same volatile-write-plus-fence loop as everything else above.

**Honest limits:**

- **The fence is best-effort.** It defeats dead-store elimination of the wipe, but it
  is not a hardware memory barrier and gives no guarantee against secret copies that
  the compiler placed in CPU registers or spilled to the stack.
- **Transient copies of the expanded key are not wiped.** A move in Rust copies the
  value's bytes and does not erase the source, so every move of a key-bearing value can
  leave a dead image that nothing scrubs: `AesGcm256::new` returns its value and it is
  then moved into the wrapper, into an `Option`, and into a struct field; and
  `Transport::into_datagram_with_epoch` moves the receive key out of its `CipherState`
  into the epoch ratchet, leaving the moved-from slot's key bytes as dead stack of that
  function (the source state is unkeyed afterwards, so its drop wipes nothing). This is
  the same class as the point above — once per key or once per session, not once per
  message.
- **Library-owned intermediates are not zeroized.** Secret values materialized inside
  the underlying libraries — `eccoxide` `Scalar`/`Point` values created during DH,
  signing, and key generation, and `cryptoxide`-internal scratch buffers other than the
  AEAD key schedule described above; this includes the keyed HMAC-SHA-512 states
  `cryptoxide` builds from a `Hedged` seed and from each extracted key, and the
  temporaries through which it returns each output — are **not** wiped, because `hiss` cannot reach
  inside those library-owned types. This is a known, accepted limitation that depends
  on upstream support to close.
- **ML-KEM's intermediates are not zeroized.** What `cryptoxide`'s `mlkem` module
  creates while computing — intermediate polynomials, hash states, the decrypted
  message, the rejection secret and the re-encryption during decapsulation, and the
  copies of the key pair and shared secret its functions make before returning
  them — is not wiped, because `hiss` cannot reach it.
- **ML-DSA's intermediates are not zeroized.** What `cryptoxide`'s `mldsa`
  module creates while computing — the secret vectors it decodes from the
  expanded key at every signature, the masks and their images, hash states,
  and the copies its functions make of what they return — is not wiped,
  because `hiss` cannot reach it. FIPS 204 §3.6.3 requires such values to be
  destroyed; this implementation does not meet that for library-owned
  memory.
- **Moved ML-KEM shared secrets leave transient copies.** As for the AES-GCM key above,
  a move copies bytes and does not erase the source. A `SharedSecret` returned by
  ML-KEM decapsulation, or together with the ciphertext by encapsulation, is moved on
  its way to the caller, and each move can leave a dead image of its 32 bytes that
  nothing scrubs. The private key is not moved this way: its seed and expanded key are
  copied into the key's heap allocation once, and moving the key moves pointers only.
- **The ECDSA nonce outlives signing as library-owned values.** `hiss` wipes its own
  copy: the RFC 6979 HMAC-DRBG state (`K` and `V`; the accepted `V` is the nonce's byte
  encoding) is built in place, never moved, and wiped when signing returns. That does
  not remove the nonce from memory. It also exists as `eccoxide` `Scalar` values — the
  parsed nonce in `hiss`'s own signing frame, beside the wiped state, and its inverse in
  `eccoxide`'s frames — next to a `Scalar` copy of the private key. And `cryptoxide`
  copies `K` verbatim into block-sized scratch on every HMAC init, passes each HMAC
  output (the accepted `V` included) through a by-value temporary of its own, and keeps
  `K`-derived hash state in its contexts; its only clears are ordinary stores, which
  are absent from the opt-level 3 disassembly (`aarch64`, `cryptoxide` 0.6.8). `hiss`
  wipes none of those: the copies the compiler makes when such a value is returned or
  moved are out of its reach, so wiping the named locals would not close it. They are
  the library-owned intermediates of the bullet above, named here because a signature's
  nonce is as sensitive as the key that made it.
- **`seed()` exposes raw secret bytes.** `SoftwareEd25519PrivateKey::seed()` returns
  the raw 32-byte seed (needed to persist/seal the key). The owning key zeroizes on
  drop, but any bytes a caller copies out are the caller's responsibility.
- **`to_seed()` on the ML-KEM private keys and `seed()` on the ML-DSA ones
  expose raw secret bytes**, by reference. A copy the caller makes is the
  caller's to wipe.
- **ML-KEM static keys held by `hiss-apple/`:** the shared secret is returned to the
  process, where the crate wipes the buffer it receives it into and hands it on as a
  `SharedSecret`, wiped on drop as described above; CryptoKit's handling of its copy
  is not verified. A software-custody key record contains the seed in plaintext; the
  crate's `StoredKey` is wiped on drop, but copies made by the caller or by the
  keychain framework, and those made while computing the record's checksum, are not
  wiped by this crate.

## Known limitations and non-goals

- **Not audited; pre-1.0.** No external cryptographic audit has been performed; the
  API and posture may change before 1.0.
- **Curated surface.** Only the patterns, curves, ciphers, and hashes in [Scope](#scope)
  are implemented — not the full Noise matrix.
- **`SHA384` is outside the Noise specification.** Its HASHLEN, 48, is
  not one the specification allows; `hiss` extends the rules as for 64
  (`hiss::noise::hash`). It interoperates only with an implementation
  that makes the same choices, and its handshake vectors come from
  `snow` and clatter driven through adapters written in `hiss-interop`
  (`snow` outside the surface it supports), not from a third party
  that ships it. Choosing `Sha384` sets the hash of the Noise handshake
  only (`h`, the chaining key, HKDF). The hashing inside ML-KEM and
  ML-DSA is theirs (FIPS 203, FIPS 204), as is that of the classical
  signatures (P-256 ECDSA over SHA-256, Ed25519 over SHA-512), and
  `provider::Hedged` derives with HKDF-SHA-512 whatever the suite;
  whether a suite meets a given policy is for the deployment to judge.
- **ML-DSA: one variant.** Pure ML-DSA only, and hedged signing only in the
  software signer. No HashML-DSA, no external-μ or streaming interface, no
  deterministic signing, no expanded-key import, no ML-DSA-44, no hybrid or
  composite signatures, and no certificate or key-container formats. To
  sign something large, sign a digest of it under a domain of its own, so
  that a digest is never read as a message. FIPS 204 section 5.4 asks for
  an approved hash function or XOF with at least 256 bits of collision
  strength for ML-DSA-87 (SHA-512, SHA3-512, or SHAKE256 with a 512-bit
  output) and 192 bits for ML-DSA-65 (SHA-384, SHA3-384 or the former); a
  digest shorter than 512 or 384 bits, or SHAKE128 at any output length,
  lowers the strength below the parameter set's.
- **No `fallback` / compound protocols.** The Noise `fallback` modifier (`XXfallback`,
  Noise Pipes / 0-RTT-with-retry) is intentionally not implemented. It is optional in the
  spec and unnecessary for the targeted use cases — a deliberate scoping decision, not an
  oversight. `snow` omits it likewise.
- **Noise KAT provenance.** The frozen P-256 Noise vectors are agreement-with-snow,
  not standards-body vectors. The P-384 and P-521 ones are `hiss`'s own output, a
  regression lock and nothing more. X25519 and X448 now carry frozen **third-party**
  (`cacophony`) vectors, but "third-party" there means *independent of snow*, not
  *from a standards body* — nobody in this chain audited the Cacophony
  implementation. The PQNoise vectors are agreement with one implementation,
  clatter 2.3.0, not conformance — PQNoise has no standard — and the `pqN`
  ones are `hiss`'s own output.
- **No constant-time claim for the software NIST curves on this release.** `hiss`
  requires `eccoxide` 0.6.0, and the claim earlier releases made for software P-256
  is not carried over to it. Timing behaviour on these curves is in any
  case only as strong as that upstream backend, which `hiss` does not independently
  verify — see
  [Software P-256](#software-p-256-default-p-256-backend-all-platforms).
- **Unproven Enclave path.** No test that reaches a real Secure Enclave key runs in
  CI: the three unit tests are `#[ignore]` and the usage doctest is `no_run` (they
  need Secure Enclave hardware, and the two Keychain round-trips a codesigned binary
  as well). See
  [Apple Secure Enclave](#apple-secure-enclave-macosios-opt-in).

---

*This document describes the security posture of `hiss` as of `0.5.x`. If you find a
discrepancy between this document and the code, that is itself a bug worth reporting.*
