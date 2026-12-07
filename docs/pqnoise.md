# PQNoise in hiss: wire specification

This document fixes, byte for byte, what hiss sends and expects for its
PQNoise handshakes: Noise handshake patterns whose key agreement is a
key-encapsulation mechanism (ML-KEM, FIPS 203) instead of Diffie–Hellman.
It is the reference for the `pq*` patterns in `hiss::noise::pattern::pq` and
for any pattern written with the `ekem` / `skem` tokens of `noise!`.

PQNoise comes from *Post Quantum Noise* (Angel, Dowling, Hülsing, Schwabe,
Weber; ACM CCS 2022; IACR ePrint 2022/539, revision of 2023-09-25),
referred to below as **the paper**. The paper does not fix a byte-level
wire format, and its pseudocode is not internally consistent, so it is not
used as the wire specification. hiss follows the token processing of the
authors' reference code (nyquist `experimental/pqnoise`) as carried forward
by clatter 2.3.0, a third-party Rust implementation. Where this document
and the paper disagree, this document describes hiss; § Deviations lists
every such point.

Everything not stated here is standard Noise (revision 34): the
`SymmetricState` and `CipherState` objects, `MixHash`, `MixKey`,
`MixKeyAndHash`, `EncryptAndHash`, `DecryptAndHash`, HKDF, `Split`,
transport messages and rekey.

Static-key custody (software or Secure Enclave) does not change the wire
format; see
[`hiss-apple`](https://github.com/primetype/hiss/tree/main/hiss-apple).

No PQNoise handshake signs. Signatures beside the channel are ML-DSA
(FIPS 204), in `hiss::curve::mldsa`, with ML-DSA-87 beside ML-KEM-1024 as
the recommended pairing; what a signature covers and how it relates to a
handshake are the application's, and nothing in this document depends on
them.

## Contents

- [Suites and protocol names](#suites-and-protocol-names)
- [Tokens](#tokens)
- [Deviations from the paper](#deviations-from-the-paper)
- [Validity rules](#validity-rules)
- [The own-freshness rule](#the-own-freshness-rule)
- [Validation and failures](#validation-and-failures)
- [Randomness: coin order](#randomness-coin-order)
- [Randomness: a state that repeats](#randomness-a-state-that-repeats)
- [Randomness: hardening the generator](#randomness-hardening-the-generator)
- [Message sizes](#message-sizes)
- [Patterns](#patterns)
- [Deferred authentication](#deferred-authentication)
- [Why `vouch` is sound (derived)](#why-vouch-is-sound-derived)
- [What is unstandardised or unproven](#what-is-unstandardised-or-unproven)

## Suites and protocol names

A PQNoise suite uses one ML-KEM parameter set for every key in the
handshake, ephemeral and static alike:

| Parameter set | hiss type | Name token | Public key | Ciphertext | Shared secret |
|---|---|---|---|---|---|
| ML-KEM-768 | `MlKem768` | `MLKEM768` | 1184 | 1088 | 32 |
| ML-KEM-1024 | `MlKem1024` | `MLKEM1024` | 1568 | 1568 | 32 |

The protocol name is

```text
Noise_pq<PATTERN>[pskN]_<MLKEM768|MLKEM1024>_<ChaChaPoly|AESGCM>_<SHA256|SHA384|SHA512|BLAKE2s|BLAKE2b>
```

for example `Noise_pqIK_MLKEM768_ChaChaPoly_SHA256` or
`Noise_pqIKpsk1_MLKEM1024_AESGCM_BLAKE2b`. The paper defines no name
string. This form is the one clatter, go-clatter and katzenpost/nyquist
emit; it is an **unofficial convention**, as hiss's `P256` token is. A name
longer than `HASHLEN` is hashed by `InitializeSymmetric`, as Noise requires.
Mixed parameter sets (an ephemeral of one set and a static of another) are
not supported.

`SHA384` is not a Noise hash name, and clatter does not ship it; its
HASHLEN is 48, and hiss extends Noise's rules to it as the
`hiss::noise::hash` module docs say. Every PQNoise name hiss ships is
at most 42 bytes over `SHA384`, so it is padded.

`noise!` takes the pattern part of the name from an explicit wire name,
`pub PqIK as "pqIK"<…>`, because a Rust type named `pqIK` fails the
project's lint gate. A KEM pattern's wire name must start with `pq`; a DH
pattern's must not.

## Tokens

The prologue is `MixHash`ed, as in Noise. A pre-message `s` (written
`-> s` or `<- s` before `...`) is `MixHash`ed only, the initiator's first
when both parties have one (Noise §7.1; `noise!` rejects a pattern that
writes `<- s` above `-> s`). Then each token of each message, in order:

| Token | Writer | Reader |
|---|---|---|
| `e` | Generate an ML-KEM key pair from fresh coins `d`, `z`. Write the encapsulation key **in clear**. `MixHash(ek)`; if the pattern contains any `psk` token, also `MixKey(ek)`. | Read the encapsulation key and validate it (§ Validation). `MixHash(ek)`; `MixKey(ek)` if the pattern has a `psk`. |
| `s` | `EncryptAndHash(ek_s)`: encrypted if a key is set, in clear (and `MixHash`ed) otherwise. | `DecryptAndHash`, then validate the key. |
| `ekem` | `(ct, K) ← Encaps(re)` with fresh coins `m`. Write `ct` **in clear, always**. `MixHash(ct)`, then `MixKey(K)`. | `MixHash(ct)`; `K ← Decaps(e, ct)`; `MixKey(K)`. The local ephemeral is destroyed after this single use. |
| `skem` | `(ct, K) ← Encaps(rs)` with fresh coins `m`. `EncryptAndHash(ct)` (in clear, and `MixHash`ed, if no key is set), **then** `MixKeyAndHash(K)`. | `ct ← DecryptAndHash(…)`; `K ← Decaps(s, ct)`; `MixKeyAndHash(K)`. |
| `psk` | `MixKeyAndHash(psk)` | same |
| payload | `EncryptAndHash(payload)` at the end of every message | `DecryptAndHash` |

The encapsulating party is always the message's sender; the decapsulating
party is the owner of the key the token targets: `ekem` targets the
recipient's ephemeral, `skem` the recipient's static. In every pattern hiss
ships, only the responder sends `ekem` and only the initiator sends `e`.

After the last message both parties call `Split`, exactly as in Noise: the
first output keys initiator-to-responder transport, the second
responder-to-initiator.

## Deviations from the paper

1. **`skem` uses `MixKeyAndHash`**, not the paper's `ck.in(K)`. Both make
   HKDF output 1 the new chaining key; `MixKeyAndHash` also mixes output 2
   into `h` and keys the cipher with output 3. Every implementation that
   interoperates does this. The paper's proof does not cover `h`, so this
   choice is outside it.
2. **Per-token Noise framing.** Each `s`, encrypted `skem` ciphertext and
   payload is its own `EncryptAndHash`, not the single packed AEAD of the
   paper's Appendix G.
3. **The prologue and pre-message keys are hashed**, as in Noise. The
   paper's Appendix G hashes only the protocol label.
4. **`e` is also `MixKey`ed in a pattern with a `psk`** (Noise §9.2).
5. **`psk` is a Noise extension the paper does not have.** `pqIKpsk1` is a
   hiss pattern, taken from clatter 2.3.0, with no counterpart in the paper.
6. **Validity rules.** The paper states none. hiss enforces the rules in
   § Validity rules, one of which, the own-freshness rule, is hiss's own.
7. **Each ephemeral decapsulates once** (NIST SP 800-227 §4.2): the key is
   taken out of the state by the decapsulation and dropped.
8. **No randomness hardening inside the handshake (the paper's
   SEEC).** The handshake does not derive its coins from a long-term
   secret: every coin comes from the provider's random number
   generator. A caller can put the hardening there instead; see
   § Randomness: hardening the generator. Either way it is invisible
   on the wire. See § What is unstandardised or unproven for what a
   predictable generator costs.

## Validity rules

`noise!` rejects a KEM pattern at compile time unless it satisfies all of
the rules below. The error points at the offending token, except for two
whole-pattern conditions: a party completing without fresh material of
its own (rule 5 at `Split`) points at the pattern's name, and the size cap
(rule 8) is a constant-evaluation error over the whole invocation that
names the message.

1. **Targets exist.** `ekem` needs the recipient's `e`, `skem` the
   recipient's `s`, from a pre-message or an earlier message. (Also
   enforced by the pattern's type-level well-formedness fold.)
2. **One family.** A pattern uses DH tokens (`ee`, `es`, `se`, `ss`) or KEM
   tokens (`ekem`, `skem`), never both; a KEM pattern runs only over a KEM
   (`MlKem768`, `MlKem1024`) and a DH pattern only over a DH curve. Also
   enforced by trait bounds: `Protocol` ties the pattern's family to the
   curve's, and the message-size machinery sizes a token only over a curve
   of its family.
3. **Each key once.** A party sends its `e` at most once and its `s` at
   most once, pre-messages included (Noise §7.3 rule 2), and each ephemeral
   receives at most one `ekem`. The single `ekem` is also enforced at run
   time: the decapsulation takes the ephemeral out of the state, so a
   second one fails with `MissingEphemeralKey`.
4. **Every static is challenged.** Every static key, sent or pre-known, is
   the target of a later `skem` from the other party: otherwise its owner
   can never prove possession of it.
5. **Own freshness** (next section). Also enforced at run time.
6. **Token order.** Within a message: `ekem`, then `skem`, then `e`/`s`;
   `psk` may sit anywhere (the paper's §2.4 order; clatter's rule).
7. **Name prefix.** See § Suites and protocol names.
8. **Size.** Each handshake message of a suite is at most 65535 bytes (a
   compile-time assertion, evaluated for suites, not markers).

Messages alternate, starting with the initiator.

## The own-freshness rule

Noise §7.3 lists the validity rules for DH patterns. Its rule 4 reads, in
full:

> 4. After performing a DH between a remote public key (either static or
>    ephemeral) and the local static key, the local party must not call
>    `ENCRYPT()` unless it has also performed a DH between its local
>    ephemeral key and the remote public key.  In particular, this means
>    that (using canonical notation):
>
>    After an `"se"` token, the initiator must not send a handshake payload
>    or transport payload unless there has also been an `"ee"` token.
>
>    After an `"ss"` token, the initiator must not send a handshake payload
>    or transport payload unless there has also been an `"es"` token.
>
>    After an `"es"` token, the responder must not send a handshake payload
>    or transport payload unless there has also been an `"ee"` token.
>
>    After an `"ss"` token, the responder must not send a handshake payload
>    or transport payload unless there has also been an `"se"` token.

The first of the two purposes Noise gives for this check is:

> First, it is necessary because Noise relies on DH outputs involving
> ephemeral keys to randomize the shared secret keys.  Patterns failing this
> check could result in catastrophic key reuse, because the victim might
> send a message encrypted with a key that doesn't include a contribution
> from their local ephemeral key (or where the contribution from their local
> ephemeral was nullified by an invalid ephemeral from the other party).

A KEM has no "DH between its local ephemeral key and the remote public
key", so rule 4 cannot be applied as written. hiss's rule for KEM patterns
is a **strengthening** of it — unconditional, where rule 4 is triggered by
a DH with the local static key:

> **Own freshness.** A party never performs an AEAD encryption — of an `s`,
> of an `skem` ciphertext, of a handshake payload, or of transport data —
> unless it has already mixed fresh key material of its own into the
> chaining key.

What counts as a party's own fresh material:

- the `K` of an `ekem` or `skem` the party **encapsulated** in an earlier
  token. An `skem` does not cover its own ciphertext, which is encrypted
  before its `K` is mixed;
- the `K` the party **decapsulated with its own ephemeral key** (an `ekem`
  aimed at its `e`);
- the party's own `e`, when the pattern has a `psk` (and `e` is therefore
  `MixKey`ed).

What never counts: a `K` decapsulated with the party's **static** key (the
peer chose it, and a replayed message repeats it), a `psk`, and the peer's
`e`.

All of this assumes that the party's randomness does not repeat. A party
restored or cloned together with its generator has no fresh material of
its own, on either side; see § Randomness: a state that repeats.

Why a decapsulated `K` counts when the ephemeral is the party's own: in
ML-KEM, decapsulation yields `G(m′ ‖ H(ek))` on success and `J(z ‖ c)` on
implicit rejection, with `z` part of the fresh key pair. Under a fresh key
pair it therefore differs across sessions even for a ciphertext an attacker
chose. This is a requirement on any KEM hiss would accept (documented on
`KemCurve`): decapsulation binds the shared secret to the decapsulator's
key pair, on both paths.

The rule also applies at `Split`: a party that will hold a send cipher must
have mixed fresh material of its own. The only exception is the recipient
of a one-way pattern, which holds no send cipher (`pqN`'s recipient gets a
receive-only transport).

Enforcement is twofold. `noise!` refuses to generate a pattern that breaks
the rule, naming the token. And the handshake engine checks it again at run
time, whenever a cipher key is set, before every encrypting step and before
any coin is drawn, and at `Split`: a sequence driven outside `noise!` fails
with `HandshakeError::FreshnessViolation` instead of encrypting. An
encryption under no key yet (the first message of pqNN, pqIN or pqXX,
pqIK's clear `skem` ciphertext) is not an encryption and is not checked.

Examples the rule rejects: `psk, skem` (a "pqNpsk0": the `skem` ciphertext
would be encrypted under a key derived from the PSK alone);
`<- s ... -> skem / <- e` (the responder's payload would be encrypted under
a key the initiator alone chose); `-> s, <- s ... -> skem / <- skem`;
`-> psk, e / <- s, e / -> skem` (the responder's `s` would be encrypted
under a key the PSK and the initiator's `e` alone determine).

hiss applies this rule to KEM patterns only. Its classical DH patterns
follow Noise: `noise!` enforces §7.1's message order (the initiator sends
first, then the parties alternate, as for KEM patterns), §7.3 rule 4 as
quoted above, and §9.3 for patterns with a `psk` ("A party may not send any
encrypted data after it processes a "psk" token unless it has previously
sent an ephemeral public key (an "e" token), either before or after the
"psk" token."), at expansion only — classical handshakes have no run-time
counterpart of the freshness guard, because only `noise!` generates them.

## Validation and failures

**Encapsulation keys.** Every encapsulation key read from the wire (`e`,
and `s` after decryption) gets the FIPS 203 §7.2 checks: the length (fixed
by the message's type) and the modulus check — every 12-bit coefficient
must be below `q = 3329`. A failure aborts the read with
`HandshakeError::InvalidPublicKey`. A configured key (a pre-message `rs`
passed to a constructor) is a typed `MlKem768PublicKey` /
`MlKem1024PublicKey`, which cannot be built without the same checks.

**Ciphertexts** are checked by length only, which the message's type fixes.
ML-KEM decapsulation does not fail on a wrong ciphertext; it returns an
unrelated secret (implicit rejection), which surfaces as the next tag
failure. Every message whose last asymmetric token is `ekem` or `skem`
carries a payload tag with `ad = h`: that tag is the key confirmation, and
it binds the ciphertext and the encapsulation key into the transcript.

**Provider faults and forgeries are different errors.** While reading a
handshake message, an error from the KEM provider's decapsulation is
reported as `HandshakeError::Crypto`, with the provider's error as its
source: something went wrong on this side (an unavailable key or device),
not in the message. It is never caused by the message's content, because
ML-KEM rejects a wrong ciphertext implicitly, and `KemProvider`
implementations must do the same. Everything about the received bytes is
another variant: a failed tag — which is also how a wrong ciphertext
surfaces — is `DecryptionFailed`; a malformed encapsulation key is
`InvalidPublicKey`. Treat `Crypto` exactly like a failed tag in what you
send back to the peer. A fault while reading the **first** handshake
message can be retried by building a new state for that role and reading
the same bytes again, as if the message had arrived twice. A fault in any
later read — the initiator's `skem` in message 2 of pqIK, for instance,
which uses its static key — ends that handshake: the state that read it is
consumed, and the handshake restarts from message 1 with fresh state.
Retry a bounded number of times: anyone who knows your public key can make
you decapsulate with your static key, so retrying while the provider is
down repeats whatever they send. (Encapsulation errors, while writing, are
`Crypto` too, as for DH.)

## Randomness: coin order

Each party draws from its own provider's random number generator, in token
order, and nothing else:

- writing `e`: `d` (32 bytes), then `z` (32 bytes), the ML-KEM key
  generation seed;
- writing `ekem` or `skem`: `m` (32 bytes).

Static keys are generated or imported by the caller before the handshake
(generation draws `d` then `z`). Reusing one long-lived static across
handshakes draws nothing either way: a `duplicate` of the key, or a
`SharedKemStatic::handle` to it, which keeps a single copy of the secret
for every handshake (`provider::SharedKem`). Nothing else in a handshake
draws: hiss assigns each handshake
an identifier for `vouch` from a process-wide counter, not from the
generator. Drawing in this order, with the same coins, hiss's messages
are byte-identical to clatter 2.3.0's for the same protocol name (see
§ What is unstandardised or unproven for clatter's pqKN);
`tests/pqnoise_kat.rs` pins this against vectors clatter generated
(`tests/vectors/pqnoise/PROVENANCE.md`, in the repository).

Every encapsulation discloses `m` to the peer who decapsulates, so the
generator must be one whose outputs reveal nothing about its state or its
other outputs, and it must never give the same output twice: a repeated
`m` is disclosed to whoever decapsulates it each time (§ Randomness: a
state that repeats); FIPS 203 §3.3 asks for a security strength of at
least 192 bits for ML-KEM-768 and 256 bits for ML-KEM-1024.

## Randomness: a state that repeats

Everything else in this document assumes that a party's generator gives
it values it has not given before. This section is about a party for
which that fails entirely: its whole state comes back as it was, and its
generator returns the same values again. That happens to a process forked
without reading the operating system again; to a provider cloned together
with a generator whose clone copies its state (a provider can derive
`Clone` from what it holds, as `EphemeralOnly` does); to a machine
restored from a snapshot, or cloned; with a fixed test seed, at every
start; and it can happen with a source weakly seeded at start-up.

**The rule.** A party in that state recomputes the same secrets from the
same inputs: the same ephemeral keys and the same encapsulation coins. And
the keys of a session depend on the secrets, not on the payloads or on
the rest of the transcript. The chaining key takes in key material only
(KEM shared secrets, DH outputs, the pre-shared key and, in a pattern with
a `psk`, the public ephemeral keys; § Tokens), and `Split` derives the
transport keys from the chaining key alone. The prologue, the payloads
and every other byte are hashed, and no key is derived from the hash. So
whatever the earlier life's keys protected can be exposed or accepted
again. **hiss offers no protection for a party in that state**: in
PQNoise or in a classical handshake, as initiator or as responder, with
any generator, hardened (§ Randomness: hardening the generator) or not.

Two things this takes away from the rest of this document. The
own-freshness rule (§ The own-freshness rule) and the argument of § Why
`vouch` is sound both rest on a party's own fresh material: its `e`, the
`K` it encapsulated, the `K` decapsulated with its own ephemeral. Under a
repeated state none of that is fresh, for the initiator or for the
responder. And for a KEM a repeated coin is a disclosed coin: every
encapsulation gives `m` to the peer who decapsulates, so a coin that comes
out twice is held by whoever was its recipient the other time, whatever
it is used for and whichever key it is used with this time.

**Examples.** Each of the following was run against hiss with a generator
seeded twice (`tests/pqnoise_repeated_state.rs`), on the pattern named:
PQNoise patterns over ML-KEM-1024, classical ones over X25519 unless
another curve is named. They are examples and not a list of what can
happen. Nobody has enumerated what a repeated state allows, and that a
case is missing here says nothing about it.

- *A recording is taken for a live peer.* pqIKpsk1: a responder whose
  state repeated was sent a recorded first message, wrote the same second
  message again, and `confirm` succeeded on the initiator's recorded first
  record, with no initiator there. An initiator whose state repeated wrote
  the same first message again and accepted the responder's recorded
  answer; the same on pqXX and on classical XX. What such an initiator
  then sent that differed from the first time went out under a key and
  nonce already used.
- *Nobody replays anything.* pqIKpsk1: an initiator whose state repeated
  dialed the same responder with another first payload, and the two
  payloads were on the wire under one key and nonce. pqN, classical N and
  K: a one-way sender whose state repeated sent something else to the same
  recipient, and its first payload and the records it wrote after it were
  under a key and nonce already used. pqIKpsk1, classical XX: both ends
  repeated together, and a second session, under another prologue and
  with other payloads, ran both directions of its transport under the
  first session's keys.
- *Content the peer never sent is accepted.* pqKN: a responder whose state
  repeated was sent a recorded `e` with another payload, then the
  initiator's recorded first record; `confirm` succeeded and `vouch`
  returned the payload the initiator never sent. pqNN: the recorded first
  record was accepted after the changed payload. pqXX, classical XX: the
  responder took a recorded `e` with another payload and wrote its second
  message under a key and nonce already used. Classical KN: in place of
  the recorded `e`, bytes the responder had never seen that give the same
  Diffie–Hellman results (over X25519, the same key with its unused high
  bit set; over P-256, the negated point, which has the same
  x-coordinate), with another payload; the responder took the payload and
  accepted the initiator's recorded first record. Custom classical
  patterns with a `psk` and no `es` before the first payload: in KNpsk2 a
  party with no key and no pre-shared key replaced the encrypted first
  payload, in KNpsk0 a holder of the pre-shared key did; in both, the
  responder then accepted the initiator's recorded first record.
- *A first message written anew is answered with the old coins.* pqNK: a
  party with no key wrote a first message of its own around a recorded
  `e`. pqIKpsk1: a holder of the pre-shared key did. The responder read it
  and answered with the coins of the first life: the same `ekem`
  ciphertext, byte for byte.
- *A repeated coin reaches someone else.* pqNN: a stranger that dialed a
  responder whose state had repeated was sent the coin of the earlier
  session, and with a recording of that session it read it. pqIKpsk1: a
  holder of the pre-shared key that had been sent the responder's `skem`
  coin in a session of its own claimed another party's static key after
  the responder's state repeated, and was confirmed as that party. And an
  initiator whose state repeated dialed another responder; the responder
  of its earlier session, with the pre-shared key and the coin it had been
  sent, answered as that responder, and the initiator accepted the answer.
  (These tests take the coin from a log of the generator; decapsulation
  recovers `m`, § Randomness: coin order. What a known coin allows without
  any repeat is pinned by `tests/pqnoise_known_coin.rs`.)

A key and nonce used twice voids the cipher's guarantees for that key.

**The only thing that helps** is an input that the repeat does not
repeat: system randomness that really differs after the event. hiss
cannot supply it and cannot check it. A session that was already
established when a snapshot was taken comes back with its keys and nonce
counters, whatever generator is in use.

## Randomness: hardening the generator

During a handshake hiss asks the provider's generator for the values
listed in § Randomness: coin order and for nothing else, each as one
32-byte request (`e` is two).
A generator that computes every output from a long-term secret and
fresh system randomness together therefore stands between the system's
randomness and every coin of the handshake. That is the role the
paper gives `GenRand`. The paper leaves the scheme to the
implementation, and its long-term secret is a key of its own,
generated beside the static key, so a static key held in hardware is
no obstacle.

hiss ships such a generator, `hiss::provider::Hedged`: each 32 bytes
are HKDF-SHA-512 with a 32-byte seed the caller keeps on the device as
salt, 32 bytes read from the system for that block as input, and a
label, a purpose, a process-wide counter, an offset, a caller context
and a binding as info. It is in the shape of RFC 8937, with a stored
seed where the RFC has a signature. It is off unless the caller builds
a provider with it, and the frozen vectors do not exercise it; it has
a lock of its own.

What it gives. While the seed is secret, system randomness that is
predicted, or exposed afterwards, does not reveal a coin, as long as
no two blocks share system randomness, counter, context and binding.
If the seed is known and the system randomness sound, the coins are
as good as the system randomness. If both are known, so is every
coin. These rest on the usual assumptions about HMAC and are not a
proof about hiss: the paper's theorems are stated for its own
protocol, which hiss departs from (§ Deviations from the paper), and
pqIKpsk1 has no proof with or without hardening.

A generator is never told what a coin is for. A provider is.
`hiss::provider::HedgedKem` wraps a KEM provider built on a `Hedged`
generator and tells the generator, for each coin, the key it is
encapsulated to; the generator mixes that key, and the keys the
provider encapsulated to before it, into the bytes it returns during
that call. This goes beyond the paper, which does not bind. Use it
for every PQNoise handshake that uses the generator.

**For a state that repeats, the hardening does one thing.** With
`HedgedKem`, a coin that is computed again because the generator's
whole state repeated is only ever the coin of an encapsulation to the
same recipient key, after the same recipient keys before it. A party
that was sent a coin in an earlier session of its own does not thereby
hold a coin encapsulated to another key. This is measured for
encapsulations made through `HedgedKem`'s own `encapsulate`, with
`EphemeralOnly` as the inner provider, which draws every coin from
the generator during the call that uses it, for the key that call was
given (`HedgedKem` checks that bytes were drawn, not that they became
the coin), and with nothing else drawing from that generator; and
with `SharedKem` in either place, inside `HedgedKem` around
`EphemeralOnly` or around `HedgedKem`, which it forwards each call
to. With any other inner provider it is not
established. A coin that a provider draws inside any other call, or
in a call made on the inner provider directly (through `get_mut`), is
not bound to a key. The second sentence is for a
seed that is secret. One consequence is measured, on pqIKpsk1, in the crate's
tests, for the two pqIKpsk1 parties of the last example above. The
holder of the pre-shared key that a plain generator and `Hedged`
alone let pass as another party did not read the responder's answer
when the responder used `HedgedKem`, and nothing was confirmed. The
earlier responder that a plain generator and `Hedged` alone let
answer as another responder did not read the first message when the
initiator used `HedgedKem`. That is measured on that pattern and in
those two cases, and nowhere else.

**Everything else in § Randomness: a state that repeats stands as it
is.** If the generator's whole input repeats, its output repeats,
whatever the seed: the paper's definition assumes fresh randomness,
and RFC 8937 §8 says of itself that it "cannot provide any guarantees
of security if the CSPRNG state is cloned". The rule holds with the
hardening as without it. Examples from each of its first four groups
were run again with the hardening on, on pqIKpsk1, pqXX, pqN, pqKN and
pqNK and on classical XX, N, K and KN over X25519, and each went the
same way. So did the first of them when the one who presented the
recording was that holder of the pre-shared key: with a recording in
place of its coin it was confirmed as the other party, with
`HedgedKem` as without.

The hardening adds one place to put an input that the repeat does not
repeat: a value from outside the repeated state, given to the
generator as its context. It must be public, or impossible to guess.
It is never a place for a secret that can be guessed: if the seed and
the system randomness are both known, a guess of the context can be
checked against the ephemeral key and the ciphertexts on the wire.
hiss cannot supply such a value or check the one it is given, and a
value that is the same both times changes nothing.

The seed: 32 bytes of full entropy from a generator trusted at the
time, never derived from anything guessable, one per device, used for
nothing else, kept out of anything that synchronises, backs up or
restores onto another device. The system randomness: read from the
operating system at every block, not from a generator seeded earlier
and kept in the process.

## Message sizes

A message is the concatenation of its tokens' bytes and the payload:

| Item | Bytes |
|---|---|
| `e` | `PK` (always in clear) |
| `s` | `PK`, plus `TAG` if a key is set |
| `ekem` | `CT` (always in clear) |
| `skem` | `CT`, plus `TAG` if a key is set |
| `psk` | 0 |
| payload | its length, plus `TAG` if a key is set |

with `PK` = 1184 / 1568, `CT` = 1088 / 1568 for ML-KEM-768 / 1024 and
`TAG` = 16 for both ciphers. "A key is set" once any `ekem`, `skem` or
`psk` — or, in a pattern with a `psk`, any `e` — has been processed. Each
generated state machine exposes its sizes as `MSG1_SIZE`, `MSG2_SIZE`, …,
and `noise_message_size!` computes them for any token list.

Sizes with **empty payloads**, in bytes:

| Pattern | ML-KEM-768 | ML-KEM-1024 |
|---|---|---|
| pqN | 1104 | 1584 |
| pqNN | 1184, 1104 | 1568, 1584 |
| pqNK | 2288, 1104 | 3152, 1584 |
| pqNX | 1184, 2304, 1120 | 1568, 3168, 1600 |
| pqKN | 1184, 2208 | 1568, 3168 |
| pqKK | 2288, 2208 | 3152, 3168 |
| pqKX | 1184, 3408, 1120 | 1568, 4752, 1600 |
| pqXN | 1184, 1104, 1216, 1120 | 1568, 1584, 1600, 1600 |
| pqXK | 2288, 1104, 1216, 1120 | 3152, 1584, 1600, 1600 |
| pqXX | 1184, 2304, 2320, 1120 | 1568, 3168, 3184, 1600 |
| pqIN | 2368, 2208 | 3136, 3168 |
| pqIK | 3488, 2208 | 4736, 3168 |
| pqIX | 2368, 3408, 1120 | 3136, 4752, 1600 |
| pqIKpsk1 | 3488, 2208 | 4736, 3168 |

Add each message's payload length. The largest empty-payload message is
4752 bytes (pqKX and pqIX message 2 over ML-KEM-1024).

## Patterns

hiss ships the thirteen patterns the paper defines (its Figure 2 and, for
`pqN`, Algorithm 8) and one extension, `pqIKpsk1`. The classical patterns
K, X and Kpsk0 have no PQNoise equivalent: a KEM authenticates only the
party that decapsulates, so a one-way message cannot authenticate its
sender (the paper's §2.4).

Columns:

- **Pending side**: the role whose handshake ends before its peer has
  proven its static key. It completes into a `PendingTransport` and is
  confirmed by the first record its peer sends (`T_I`: the initiator's
  first transport record; `T_R`: the responder's).
- **`Claimed` payloads**: handshake payloads read while the reader holds a
  static key for the sender that the sender has not yet proven. They are
  returned as `Claimed<[u8; N]>` (§ Deferred authentication).
- **Responder proven / initiator proven**: the message after which the
  other side holds proof of possession of that party's static key.

| Pattern | Messages | Pending side | `Claimed` payloads | Responder proven | Initiator proven |
|---|---|---|---|---|---|
| pqN | `<- s` ... `-> skem` | one-way: sender gets `TransportSend`, recipient `TransportRecv` | — | never (one-way) | anonymous |
| pqNN | `-> e` / `<- ekem` | — | — | anonymous | anonymous |
| pqNK | `<- s` ... `-> skem, e` / `<- ekem` | — | — | msg 2 | anonymous |
| pqNX | `-> e` / `<- ekem, s` / `-> skem` | initiator | msg 2 | `T_R` | anonymous |
| pqKN | `-> s` ... `-> e` / `<- ekem, skem` | responder | msg 1 | anonymous | `T_I` |
| pqKK | `-> s`, `<- s` ... `-> skem, e` / `<- ekem, skem` | responder | msg 1 | msg 2 | `T_I` |
| pqKX | `-> s` ... `-> e` / `<- ekem, skem, s` / `-> skem` | initiator | msg 1, msg 2 | `T_R` | msg 3 |
| pqXN | `-> e` / `<- ekem` / `-> s` / `<- skem` | responder | msg 3 | anonymous | `T_I` |
| pqXK | `<- s` ... `-> skem, e` / `<- ekem` / `-> s` / `<- skem` | responder | msg 3 | msg 2 | `T_I` |
| pqXX | `-> e` / `<- ekem, s` / `-> skem, s` / `<- skem` | responder | msg 2, msg 3 | msg 4 | `T_I` |
| pqIN | `-> e, s` / `<- ekem, skem` | responder | msg 1 | anonymous | `T_I` |
| pqIK | `<- s` ... `-> skem, e, s` / `<- ekem, skem` | responder | msg 1 | msg 2 | `T_I` |
| pqIX | `-> e, s` / `<- ekem, skem, s` / `-> skem` | initiator | msg 1, msg 2 | `T_R` | msg 3 |
| pqIKpsk1 | `<- s` ... `-> skem, e, s, psk` / `<- ekem, skem` | responder | msg 1 | msg 2 | `T_I` |

Message counts change against the classical patterns where a static must
be challenged after it is sent: pqNX, pqKX and pqIX take three messages
(classical: two), pqXN, pqXK and pqXX four (classical: three).

`pqIKpsk1` is pqIK with a `psk` after the initiator's `s`. The key that
encrypts the initiator's `s` precedes the `psk`, so the initiator's
identity gets no protection from the PSK. With a per-peer PSK the
message-1 payload is authenticated symmetrically (anyone holding that PSK,
the responder included, could have written it); hiss still returns it as
`Claimed`, because the static key is not proven until `T_I`.

Against the classical pattern of the same letters, the following payloads
lose sender authentication (classically they had it at the same message):
message 1 of pqKK, pqIK and pqIKpsk1; message 2 of pqNX, pqKX, pqIX and
pqXX; message 3 of pqXN, pqXK and pqXX. pqNN, pqNK, pqKN and pqIN keep
their classical payload properties.

### Forward secrecy of payloads sent to an unproven peer

The rule: **every payload a party encrypts after it has encapsulated to a
peer static key that the peer has not yet proven** — up to the peer's
message that proves it — has at most *weak* forward secrecy. This includes
the pending side's last handshake message and everything a
`PendingTransport` sends. An active attacker can forge the peer's earlier
messages from public data alone (a ciphertext to a key it knows, its own
`e`, the claimed static key) — plus the PSK in pqIKpsk1, whose message 1
does not verify without it; every key mixed so far is then known to it
except the `K` encapsulated to the claimed static key. A later compromise
of that static private key reveals the payload. Where the encapsulation is
in the first message, nothing needs forging: such a payload has no forward
secrecy against a later compromise of the recipient's static key (and the
PSK, for pqIKpsk1), as with any 0-RTT payload.

| Pattern | First-message payload (0-RTT) | Weak forward secrecy, active attacker |
|---|---|---|
| pqN | msg 1, and all transport data | — |
| pqNN | — | — |
| pqNK | msg 1 | — |
| pqNX | — | msg 3, initiator's pending sends |
| pqKN | — | msg 2, responder's pending sends |
| pqKK | msg 1 | msg 2, responder's pending sends |
| pqKX | — | msg 2; msg 3, initiator's pending sends |
| pqXN | — | msg 4, responder's pending sends |
| pqXK | msg 1 | msg 4, responder's pending sends |
| pqXX | — | msg 3; msg 4, responder's pending sends |
| pqIN | — | msg 2, responder's pending sends |
| pqIK | msg 1 | msg 2, responder's pending sends |
| pqIX | — | msg 2; msg 3, initiator's pending sends |
| pqIKpsk1 | msg 1 (PSK also protects it) | msg 2, responder's pending sends (the forger also needs the PSK) |

A dash in the first column means the first message mixes no key before its
payload, so that payload is not encrypted at all (pqNN, pqNX, pqKN, pqKX,
pqXN, pqXX, pqIN, pqIX): send nothing there that needs confidentiality.

Classical patterns give some of these payloads more.
Noise §7.7 gives classical IK and KK message 2 (`<- e, ee, se`) destination
property 4, "Encryption to a known recipient, weak forward secrecy if the
sender's private key has been compromised": message 1 carries `ss`, so
forging it under the initiator's identity takes a static private key — the
initiator's, or the responder's own (key-compromise impersonation). So
message 2, and whatever the responder sends before the initiator's first
transport message reaches it, is safe against a *later* compromise of the
initiator's static key unless the responder's static private key was
already compromised when message 1 arrived; only after that first
transport message do the responder's sends reach destination property 5,
"Encryption to a known recipient, strong forward secrecy". In classical NX
and XX the responder is proven by `es` in message 2, so what the initiator
sends next (NX's transport messages, XX's message 3 and after) has
destination property 5 at once. The PQNoise patterns above have no such
condition: their forgery needs no static private key at all (pqIKpsk1's
needs the PSK), so the payloads in the last column have weak forward
secrecy against any active attacker.

## Deferred authentication

A KEM proves possession of a static key only when its owner uses a secret
encapsulated to it. So, in eleven of the thirteen interactive patterns
hiss ships (ten of the paper's twelve, and pqIKpsk1), one side finishes its
last handshake step before its peer has done so. hiss makes this visible in
types:

- That side completes into **`PendingTransport`**, not `Transport`. It can
  `send` (confidential to the holder of the claimed key; weak forward
  secrecy against an active attacker until confirmation) and exposes the
  peer's key only as `claimed_static() -> Claimed<&PublicKey>`. It has no
  `remote_static`, `receive`, `split`, datagram conversion, `rekey` or
  session id.
- **`confirm(record, out)`** decrypts the peer's first transport record. On
  success it returns the plaintext length and a confirmed `Transport`. An
  output buffer too small hands the pending state back
  (`ConfirmError::Retry`) without touching the cipher; anything about the
  record itself — over-long, shorter than a tag, failing the tag — is
  terminal (`ConfirmError::Failed`).
- **`into_unverified()`** hands the `Transport` over without that check.
  It is the supported path for an application that confirms the peer
  itself — for instance one that runs the session over datagrams
  (`into_unverified()`, then `into_datagram()` or
  `into_datagram_with_epoch(n)`), where the in-order `confirm` does not
  apply. Such an application takes on what `confirm` does. Until a record
  from the peer opens under the transport's receive key, `remote_static()`
  is only the key the peer claimed, what this side sends has weak forward
  secrecy, and the handshake's `Claimed` values are unproven. The first
  record that opens — in datagram mode at any counter and with any
  associated data — is the same proof `confirm` gives (see "Why `vouch` is
  sound" below). A record that fails to open proves nothing, and in
  datagram mode leaves the receive half usable, so a forgery need not end
  the session. hiss cannot `vouch` on this path: the application releases
  `Claimed` values with `Claimed::into_unverified`, on its own judgement,
  after that first record has opened.
- **Staged first-message read.** pqIK and pqIKpsk1 responders (and the
  responder of any pattern whose first message ends in an `s`, or
  `s, psk`, that follows an `skem`) can read message 1 in two calls:
  `read_message_1_intro`, which pays the static-key decapsulation and
  returns the claimed static as `Claimed` with an owned mid-state, and
  `complete`, which takes pqIKpsk1's PSK and returns what the one-shot
  read returns. It lets an application choose the PSK, or decide on the
  claimed identity, across turns of its own event loop. It proves nothing
  more than the one-shot read: the key stays a claim until the peer proves
  it — for pqIK and pqIKpsk1, with its first transport record (each
  pattern's generated docs say where) — and with pqIKpsk1 a successful
  `complete` shows only that message 1 was written with the PSK chosen.
  Nor does it move the static-key decapsulation: that is done in
  `read_message_1_intro`, before any identity is known.
- **`Claimed<T>`** wraps every value whose origin is a claim: the payloads
  listed above, and the peer key passed to an identity hook or PSK lookup
  while it is unproven. `unverified()` / `into_unverified()` are the named,
  unchecked way out — and, on the `PendingTransport::into_unverified()`
  path, how the application releases a claim once a record from the peer
  has opened.
- **`Transport::vouch(claimed)`** releases a `Claimed` value once its
  sender is proven. It succeeds only on a `Transport` from the same
  handshake as the claim: each KEM handshake carries an identifier, copied
  into every `Claimed` it produces and into its transport. A transport from
  another handshake, from a classical handshake, or from
  `PendingTransport::into_unverified()` refuses with
  `HandshakeError::UnrelatedClaim`. `split()` and `into_datagram()` consume
  the `Transport`, and neither the split halves nor the datagram halves
  can vouch: a side holding `Claimed` payloads vouches first — on the
  `Transport` its handshake completed into (the pqKX and pqIX responder,
  the pqXX initiator) or the one `confirm` returned.
- **`pqN`** is one-way: the sender gets a `TransportSend` and the recipient
  a `TransportRecv`, so the recipient cannot encrypt (it has no fresh
  material of its own). The sender's `remote_static()` is the key it
  encrypted to: configured, never confirmed. The classical one-way
  patterns (N, K, Kpsk0, X) complete the same way.
- **The engine mirrors the confirmation fold at run time.** A handshake
  state records whether it sent an `skem` to the peer's static and whether
  a later message from the peer verified, and forgets both whenever the
  peer's static is assigned again; the hidden support function that mints
  a `Transport` refuses with `HandshakeError::UnconfirmedPeer` while the
  peer's static is unconfirmed, and the one that mints a `PendingTransport`
  refuses the same way when no `skem` went to that static. `noise!` never
  reaches that error (it generates a `PendingTransport` there); it stops a
  handshake driven by hand
  through the `#[doc(hidden)]` support functions from minting a transport
  that could `vouch` for an unproven peer.

## Why `vouch` is sound (derived)

*This argument is derived for hiss; it is not from the paper, whose proof
does not model the handshake hash `h`.*

Let V hold a `Claimed` payload P, read at message j from a peer claiming
the static key `pk_S`, and let V's transport for the same handshake be
confirmed — either by `confirm()` or because the handshake ended confirmed.
Confirmation means V decrypted a record from the peer (a later handshake
message or the first transport record) under a key that depends on:

1. the `K` of an `skem` V encapsulated to `pk_S` after message j, which
   only a holder of the matching private key can decapsulate; and
2. V's own fresh coins (the own-freshness rule), so the record cannot be a
   replay from another session.

Before the peer can produce that record, it must have read V's messages
after message j, each ending in a tag with `ad = h`, where `h` covers the
whole transcript, P's ciphertext included. If the transcript the peer
holds differs from V's anywhere — in particular in P — its check of V's
tag fails and it never derives the confirming key. (This describes an
honest holder of `pk_S`. The chaining key does not depend on `h`, so the
binding to P comes only from that holder checking V's tags; a dishonest
holder is, by definition, the party P is attributed to.) So a peer able to
confirm holds the private key of `pk_S` and holds the transcript V holds:
P was written by the holder of `pk_S`, in this session.

In pqIK this makes a vouched message-1 payload not merely non-forged but
bound to a live session. The argument assumes ML-KEM's IND-CCA security,
the AEAD's and hash's usual properties, and unpredictable coins on V's side
(see below). It holds for all fourteen shipped patterns, because each
`Claimed` payload is followed, for its reader, by an `skem` to the
claimed key and then a message from the peer (validity rule 4 and the
confirmation fold `noise!` computes). The handshake identifier is what
stops a `Claimed` from one handshake being vouched for by another.

Every statement here that a read, `confirm` or `vouch` proves something
assumes that neither party's random number generator is predictable and
that neither party's generator state repeats (`SECURITY.md`, "Threat
model"; § Randomness: a state that repeats).

Nothing in this argument uses the record's position or its associated
data, only the key it opened under. So it also covers an application on the
`PendingTransport::into_unverified()` path that confirms the peer itself:
the first record from the peer that opens under V's receive key — in
datagram mode at whatever counter and with whatever associated data, which
is authenticated but not secret — proves the same as `confirm()`. A forger
has no valid record at any counter, because nonce uniqueness is the
sender's obligation and V never encrypts under its receive key. With the
epoch ratchet (`into_datagram_with_epoch`), a record in epoch `e` opens
under V's receive key with `Rekey()` applied `e` times, which only that
receive key yields, so the argument holds in every epoch; a genuine record
more than `MAX_EPOCH_JUMP` epochs ahead does not open at all, which is a
liveness matter and not evidence against the peer. hiss does not observe
that record on this path, so it is the application that releases the
`Claimed` values.

## What is unstandardised or unproven

- **No standard, no standard test vectors.** There is no specification of
  PQNoise beyond the paper, and no standards-body test vectors. hiss's wire
  format is that of clatter 2.3.0; agreement with clatter shows
  interoperability with one implementation, not conformance to a standard.
  That agreement is pinned on every `cargo test` in the repository by
  frozen vectors clatter generated (`tests/pqnoise_kat.rs`; the vectors are
  not part of the published crate) and checked live in `hiss-interop`.
  `pqN` is outside that agreement: clatter, the one implementation hiss is
  compared against, has no pqN, so hiss's pqN bytes have been compared with
  no other implementation; only a lock of hiss's own output holds them.
- **pqKN's name differs from clatter's built-in constructor.** hiss names
  the pattern `pqKN`, as the paper does. clatter 2.3.0's `noise_pqkn()`
  builds the same tokens under the name `pqNK`, so its protocol name, and
  therefore every handshake hash and key, differs from hiss's: the two do
  not interoperate on pqKN unless the clatter side constructs the pattern
  under the name `pqKN`. The tokens and wire layout are the same.
- **The protocol-name tokens** `MLKEM768` and `MLKEM1024` are an
  unofficial convention.
- **`SHA384`** is not one of the Noise specification's hashes, and its
  HASHLEN, 48, is outside the specification's 32 or 64. hiss extends
  the rules as written for 64: each cipher key is the first 32 bytes
  of a 48-byte HKDF output. clatter agrees when given SHA-384 through
  its `Hash` trait, but it does not ship it, and no implementation is
  known to ship a PQNoise suite over it or to publish vectors for one.
  It interoperates only with an implementation that makes the same
  choices.
- **`skem` → `MixKeyAndHash`** differs from the paper's Algorithm 1 and is
  outside its proof.
- **`pqIKpsk1`** is not in the paper and has no security proof.
- **The own-freshness rule** is hiss's adaptation of Noise §7.3 rule 4; it
  is not from the paper and has no proof.
- **Identity hiding** is not analysed by the paper. Where an identity
  rests on an ML-KEM ciphertext not being linkable to its target key, it
  needs ML-KEM's anonymity (ANO-CCA), which is proven for its round-3
  predecessor, not for FIPS 203 as standardised.
- **No randomness hardening by default.** The paper's SEEC
  construction derives coins from a long-term secret as well as the
  generator, so that a predictable generator does not break the
  handshake; hiss's handshake does not implement it. A caller can
  harden its generator (§ Randomness: hardening the generator); hiss
  does not do so by default, and that hardening is unreviewed. Without
  it, **a predictable random number generator on either side costs
  authentication as well as confidentiality**: a responder whose coins
  can be predicted can be made to accept an impersonated initiator by
  anyone who knows that initiator's public key, and an initiator whose
  coins can be predicted can be made to accept an impersonated
  responder. Classical IK keeps both authentications in that case
  through `ss`; pqIK does not.
- **Data sent to a peer not yet proven** — every payload a party encrypts
  after encapsulating to a peer static key that the peer has not yet
  proven, including the pending side's last handshake message and every
  `PendingTransport` send — has at most weak forward secrecy: an active
  attacker who forged the peer's earlier messages and later compromises
  the claimed static key reads it. In a first message (pqN, pqNK, pqKK,
  pqXK, pqIK, pqIKpsk1; for pqN the transport data too) it has none:
  anyone who records it and later obtains the recipient's static key (and
  the PSK, for pqIKpsk1) reads it. § Patterns lists the messages, pattern
  by pattern. For pqIK, pqKK and pqIKpsk1 message 2, among others, this
  is weaker than the classical pattern of the same letters.
- **pqIK's message-1 payload** is neither sender-authenticated nor
  replay-protected when read.
