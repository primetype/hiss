# Choosing a handshake and a suite

There is no default suite: every `noise!` declaration names its own. This page
gives the recommended starting point and says when to move off it. The
properties behind each row are in [README.md], [SECURITY.md] and
[docs/pqnoise.md], which win if this page disagrees. `hiss` is pre-1.0 and not
independently audited; its post-quantum handshakes are pure ML-KEM, with no
hybrid mode; and PQNoise is a published design (ACM CCS 2022), not yet a
standard.

## Where to start

Start with `pqXX` over `MlKem768`, `ChaChaPoly` and `Blake2b`, with `EphemeralOnly` over a CSPRNG you supply.
It needs nothing arranged in advance and ends with both sides proven: the
responder by message 4, the initiator by its first transport record. The
crate's Quickstart runs it end to end.
Move off it only when a row under Which pattern describes your situation better.

Each side keeps a long-term ML-KEM key. Generate it once, store its seed as a
secret, and check it every time you load it:

```rust
use hiss::curve::mlkem::MlKem768PrivateKey;
use hiss::noise::{Blake2b, ChaChaPoly, Hash, MlKem768};

hiss::noise! {
    /// Mutual authentication; neither side pre-knows the other's key.
    pub Channel as "pqXX"<MlKem768, ChaChaPoly, Blake2b> {
        -> e
        <- ekem, s
        -> skem, s
        <- skem
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Once, at enrolment: the 64-byte seed is the private key. Store it as a
    // secret. Pin, somewhere the seed's store cannot rewrite, its public key
    // (give that to the peers too) and a digest of the whole seed: the seed's
    // second half does not show in the public key.
    let key = MlKem768PrivateKey::generate(rand::rng())?;
    let mut vault = Vec::new(); // stands in for an OS keystore or a 0600 file
    vault.extend_from_slice(key.to_seed());
    let pinned_public = key.public_key().clone();
    let pinned_digest = Blake2b::hash(key.to_seed());

    // At every start-up: load it back, and check it is the key you enrolled.
    let seed: &[u8; MlKem768PrivateKey::SEED_SIZE] = vault.as_slice().try_into()?;
    let key = MlKem768PrivateKey::from_seed(seed)?;
    assert_eq!(key.public_key(), &pinned_public);
    assert_eq!(Blake2b::hash(key.to_seed()), pinned_digest);

    // Every handshake message has a size fixed at compile time.
    let sizes = [Channel::MSG1_SIZE, Channel::MSG2_SIZE, Channel::MSG3_SIZE, Channel::MSG4_SIZE];
    assert_eq!(sizes, [1184, 2304, 2320, 1120]);
    Ok(())
}
```

## Which pattern

"Proven" means the peer has shown it holds the static private key it
claimed, never that it is a key you trust: that check is yours (see
[Authentication you must finish yourself](#authentication-you-must-finish-yourself)).

| Your situation | Use | Notes |
|---|---|---|
| Nothing arranged in advance; both sides must be authenticated | **`pqXX`** | 4 messages. The recommended starting point. |
| The initiator already holds the responder's public key (you ship the server's key inside the client) | `pqIK` | 2 messages. Message 1's payload has no forward secrecy against a later compromise of the responder's static key. Every message 1 costs the responder a decapsulation with its static key before the initiator is authenticated: on an exposed server, above all one whose key is in the Secure Enclave, rate-limit, or use `pqXX`, whose first static decapsulation comes after a round trip. |
| As `pqIK`, and an enrolment ceremony also issued each device its own pre-shared key | `pqIKpsk1` | 2 messages. Message 1's payload has no forward secrecy against a later compromise of the responder's static key and the PSK. The responder looks up the PSK by the initiator's claimed key in `read_message_1_with` and rejects a key it did not enrol. A PSK is not an identity: if every device shares one and the responder accepts any key that brings it, any holder of the PSK gets in under a key of its own. The PSK does not hide the initiator's key, and does not stop a recorded message 1 being read again. Not in the PQNoise paper, and without a security proof. |
| As `pqIK`, but the initiator's static key should go in message 3 rather than message 1 | `pqXK` | 4 messages: an extra round trip. Message 1's payload has no forward secrecy against a later compromise of the responder's static key. |
| Both public keys were exchanged in advance (paired devices) | `pqKK` | 2 messages; neither static key goes on the wire. Message 1's payload has no forward secrecy against a later compromise of the responder's static key. |
| Anonymous client, known server | `pqNK` | 2 messages. Only the server is proven. Message 1's payload has no forward secrecy against a later compromise of the server's static key. |
| Nothing arranged in advance, and the initiator's identity need not be private | `pqIX` | 3 messages. The initiator's static key goes out in the clear in message 1. Here it is the initiator that finishes first, holding a `PendingTransport`: the responder is proven only by its first transport record. |
| A single sealed message to a known public key, no reply | `pqN` | 1 message. The sender is anonymous. Nothing it carries, the transport data after it included, has forward secrecy against a later compromise of the recipient's static key. No replay protection. |
| No authentication in the handshake | `pqNN` | 2 messages. Proves neither side: use it only with authentication layered on top. |
| The peer speaks only classical Noise | the classical pattern of the same letters (`XX`, `IK`, `IKpsk1`, `XK`, `KK`, `NK`, `IX`, `N`, `NN`) | Its properties are the classical pattern's, not the row's: see the README's classical tables. The suite is the peer's too (below). |

In `pqXX`, `pqIK`, `pqIKpsk1`, `pqXK` and `pqKK` the responder finishes first,
holding a `PendingTransport`: the initiator is proven by its first transport
record, and the responder by a handshake message (message 4 in `pqXX`,
message 2 in the others). In `pqIX` the initiator is proven by message 3.

A message-1 payload of `pqXX`, `pqIX` or `pqNN` is not encrypted at all, and no
message-1 payload, in any pattern, is replay-protected when read. Identity
hiding is not analysed for any PQNoise pattern.

What the `pqIK` row says of the cost of message 1 holds for every pattern whose
message 1 starts with `skem`: `pqIKpsk1` (the decapsulation comes before the PSK
is looked up), `pqXK`, `pqKK`, `pqNK` and `pqN`. Each message 1 costs its
recipient a decapsulation with its static key before anything about the sender
is proven, so moving from `pqIK` to one of these does not help an exposed
server: rate-limit before reading message 1, or use `pqXX`.

`pqIKpsk1` is the only PQNoise pattern with a PSK that `hiss` ships. The other
shipped patterns (`pqNX`, `pqKN`, `pqKX`, `pqXN`, `pqIN`, and the classical
`K`, `X`, `Kpsk0`, `NX`, `XN`, `KN`, `KX`, `IN`) are for situations no row
above describes; read their rows in [docs/pqnoise.md] (§ Patterns) and
[SECURITY.md] first.

## Declaring and running it

Copy the pattern's messages into `noise!`, one per line, under its wire name
(the lines above `...` are the keys known in advance); `[N]` after a message
declares an `N`-byte payload.

| Pattern | Messages |
|---|---|
| `pqXX` | `-> e` / `<- ekem, s` / `-> skem, s` / `<- skem` |
| `pqIK` | `<- s` / `...` / `-> skem, e, s` / `<- ekem, skem` |
| `pqIKpsk1` | `<- s` / `...` / `-> skem, e, s, psk` / `<- ekem, skem` |
| `pqXK` | `<- s` / `...` / `-> skem, e` / `<- ekem` / `-> s` / `<- skem` |
| `pqKK` | `-> s` / `<- s` / `...` / `-> skem, e` / `<- ekem, skem` |
| `pqNK` | `<- s` / `...` / `-> skem, e` / `<- ekem` |
| `pqIX` | `-> e, s` / `<- ekem, skem, s` / `-> skem` |
| `pqN` | `<- s` / `...` / `-> skem` |
| `pqNN` | `-> e` / `<- ekem` |

`noise!` refuses one of these names over any other messages. The messages of
every other shipped pattern, the classical ones included, are on its marker in
`hiss::noise::pattern`. The type `noise!` generates documents its own calls,
role by role, under "Usage": build your crate's documentation
(`cargo doc --open`) and read it before writing the handshake. This is `pqIK`,
for a client that ships with the server's public key, with the checks of
[Authentication you must finish yourself](#authentication-you-must-finish-yourself)
in place:

```rust
use hiss::curve::mlkem::MlKem768PrivateKey;
use hiss::noise::{Blake2b, ChaChaPoly, HandshakeError, MlKem768, Transport};
use hiss::provider::EphemeralOnly;

hiss::noise! {
    /// The client holds the server's public key; both sides are authenticated.
    pub Login as "pqIK"<MlKem768, ChaChaPoly, Blake2b> {
        <- s
        ...
        -> skem, e, s [8]
        <- ekem, skem
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    const PROLOGUE: &[u8] = b"example-protocol/1";

    // Enrolment (kept and re-checked as in the first example): the client
    // ships with the server's public key, and the server keeps the public
    // keys of the clients it enrolled.
    let server_key = MlKem768PrivateKey::generate(rand::rng())?;
    let server_public = server_key.public_key().clone();
    let client_key = MlKem768PrivateKey::generate(rand::rng())?;
    let enrolled = [client_key.public_key().clone()];

    // Client: message 1, to the key it shipped with. Its payload has no
    // forward secrecy: nothing confidential goes there.
    let client = Login::initiator(EphemeralOnly::new(rand::rng()), PROLOGUE, server_public);
    let (msg1, client) = client.write_message_1(client_key, b"get-time")?;

    // Server: the key message 1 reveals is a claim. Reject it unless it is
    // enrolled; into_unverified is the unchecked read, enough to reject on.
    let server = Login::responder(
        EphemeralOnly::new(rand::rng()),
        PROLOGUE,
        server_key.duplicate(),
    )?;
    let (request, server) = server.read_message_1_with(&msg1, |claimed| {
        match enrolled.contains(claimed.into_unverified()) {
            true => Ok(()),
            false => Err(HandshakeError::PeerRejected {
                reason: "unknown client".into(),
            }),
        }
    })?;
    // The server now holds a PendingTransport: the client is still a claim,
    // and so is the request it sent.
    let (msg2, server) = server.write_message_2()?;

    // Client: reading message 2 proves the server, and returns a Transport.
    let mut client = client.read_message_2(&msg2)?;
    let mut wire = [0u8; 2 + Transport::<Login>::OVERHEAD];
    let n = client.send(b"go", &mut wire)?;

    // Server: the client's first record proves the client; an error here ends
    // the session. Only now is the request released, and acted on.
    let mut got = [0u8; 2];
    let (m, mut server) = server.confirm(&wire[..n], &mut got)?;
    let request = server.vouch(request)?;
    assert_eq!((&request, &got[..m]), (b"get-time", &b"go"[..]));
    assert_eq!(server.remote_static(), Some(&enrolled[0]));

    let n = server.send(b"ok", &mut wire)?;
    let m = client.receive(&wire[..n], &mut got)?;
    assert_eq!(&got[..m], b"ok");
    Ok(())
}
```

## Which suite

| Axis | Use | Otherwise |
|---|---|---|
| KEM | **`MlKem768`** (ML-KEM-768, NIST security category 3), for its smaller messages | `MlKem1024` (ML-KEM-1024, category 5), the larger parameter set, when a peer or a policy requires it. With empty payloads a whole handshake is 37% to 44% larger, pattern by pattern (a single message, 31% to 44%): `pqXX` sends 9520 bytes in all, against 6928 ([docs/pqnoise.md], § Message sizes). |
| Cipher | **`ChaChaPoly`** | `AesGcm` when a peer requires it or you have measured it faster on your hardware. |
| Hash | **`Blake2b`** | `Sha256`, `Sha512` or `Blake2s` when a peer requires it. With `X448`, `P384` or `P521`, prefer a 512-bit hash (`Blake2b` or `Sha512`). |
| Randomness | a CSPRNG you choose: `hiss` never picks one | — |
| Curve (classical peers only) | the peer's | `X25519` and `X448` are the Noise specification's own curves (`25519`, `448`); `P256` is the one curve `AppleSecureEnclave` speaks; `P384` and `P521` are for a peer or a policy that requires a NIST curve above P-256, and no other Noise implementation is known to speak them. |
| Wire name | the pattern's own name | After `as` for a PQNoise pattern, where it must start with `pq`; for a classical pattern, as the identifier or after `as`. Any other classical name interoperates with nothing but itself. |

With a classical peer, every part of the suite is the peer's: copy its protocol name.
`Noise_XX_25519_ChaChaPoly_BLAKE2s` is `XX<X25519, ChaChaPoly, Blake2s>`:
`25519` and `448` are `X25519` and `X448`; `ChaChaPoly` and `AESGCM` are
`ChaChaPoly` and `AesGcm`; `BLAKE2b`, `BLAKE2s`, `SHA256` and `SHA512` are
`Blake2b`, `Blake2s`, `Sha256` and `Sha512`. A mismatch in any part fails the
handshake.

## Keys and providers

- **Provider:** `EphemeralOnly` over a CSPRNG you supply. It generates static
  keys but does not store them: that is yours to do. On macOS and iOS 26 or
  later, `hiss-apple`'s `SecureEnclaveKem` keeps a static ML-KEM key in the
  Secure Enclave. Where no Secure Enclave is available, its default policy
  falls back to a software key, and every key reports its custody
  (`custody()`): enrol with `Policy::RequireEnclave` where the key must be in
  the enclave (its README covers the policies, enrolment, storage and
  pinning). For a classical `P256` handshake, `AppleSecureEnclave`.
- **Static keys:** generate once; store `to_seed()` as a secret (an OS
  keystore, or a file with mode 0600 excluded from backups); load it with
  `from_seed`; compare the public key and a digest of the whole seed with the
  values pinned at enrolment, as the example above does.
- **A server reusing one static key:** hand each handshake a `duplicate()` of
  it, one more copy of the secret per handshake in flight; or, for a single
  copy, keep it in a `SharedKemStatic`, wrap the provider in `SharedKem`, and
  give each handshake a `handle()`.
- **PSKs:** `Psk::generate` from a CSPRNG at enrolment, one per device, stored
  as a secret. Never a constant, a password, or a hash of a password or short
  code.
- **Prologue:** context both sides already agree on, such as your protocol's
  name and version; a mismatch fails the handshake.

## Authentication you must finish yourself

- Read every message that reveals a peer key with `read_message_N_with`, and return `Err` unless the key is one your trust policy expects.
  Without that check the channel is encrypted to a stranger.
- A `Claimed` value is a claim: reject on it, never act on it.
  Once the peer is proven, release it with `Transport::vouch`.
- A `PendingTransport` can `send`, with only weak forward secrecy, but cannot
  receive: `confirm` the peer's first record, which proves the peer.
  If `confirm` rejects the record, tear the session down.
- For channel binding or an out-of-band comparison, `Transport::session_id()`
  is the Noise handshake hash `h`, the same on both peers.

## Limits

- One record carries at most 65519 bytes of plaintext; chunk larger data.
- `Transport` needs a reliable, in-order, exactly-once stream. A failed
  `receive` is terminal: tear the session down; do not retry the record or
  resynchronise.
- Over datagrams, `into_datagram` keeps no replay window: track the counters
  you have accepted yourself.
- Rekeying is optional and never automatic, and the 64-bit nonce never needs
  it. Both ends must rekey a direction after the same record in that
  direction. `Transport::rekey` changes both directions at once, so with
  records in flight both ways, `split()` the transport (`vouch` any `Claimed`
  value first: the halves cannot) and rekey each half after a record count
  both ends agree on.

## Never

- Accept a peer key without checking it, or act on a `Claimed` value.
- Call `into_unverified()` to get past a check. On a `Claimed` value it is the
  unchecked read, enough to reject on. On a `PendingTransport` it returns a
  `Transport` whose peer is still only claimed and which cannot `vouch`: it is
  for an application that proves the peer itself ([docs/pqnoise.md],
  § Deferred authentication).
- Put anything confidential in a payload [SECURITY.md] lists as "not encrypted".
- Retry or resynchronise a `Transport` record that failed to open.
- Hard-code a PSK or a static private key (its seed). A public key is not a
  secret: shipping the server's inside the client is what `pqIK` expects.
- Use a predictable random generator: in PQNoise it costs authentication as
  well as confidentiality.

[README.md]: https://github.com/primetype/hiss/blob/main/README.md
[SECURITY.md]: https://github.com/primetype/hiss/blob/main/SECURITY.md
[docs/pqnoise.md]: https://github.com/primetype/hiss/blob/main/docs/pqnoise.md
