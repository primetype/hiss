//! `hiss` — the [Noise Protocol Framework][noise], resolved at compile time.
//!
//! `hiss` is a Noise Protocol Framework implementation in which the
//! handshake is chosen at compile time: you name a pattern, a key
//! agreement (an ML-KEM parameter set or an elliptic curve), a cipher, and
//! a hash, and the compiler builds — and checks — exactly that protocol
//! for you. There is nothing to configure at runtime and nothing to
//! negotiate; if it builds, the handshake is well-formed.
//!
//! Its post-quantum handshakes are **PQNoise**: key agreement by ML-KEM
//! (FIPS 203) instead of Diffie–Hellman, with no elliptic-curve operation
//! in the handshake. They are pure ML-KEM, with no hybrid mode, and PQNoise
//! is a published design, not yet a standard (see
//! [Suite and breadth](#suite-and-breadth)). Their
//! messages are large: an ML-KEM-768 encapsulation key is 1184 bytes and a
//! ciphertext 1088, and the Quickstart's four messages are 1184, 2304, 2320
//! and 1120 bytes. The classical Noise suites, over elliptic-curve
//! Diffie–Hellman, are there for peers that speak classical Noise.
//!
//! `hiss` leads with post-quantum handshakes because of NIST's
//! [statement of December 3, 2026](https://www.nist.gov/pqc/nist-statement-implications-recent-research-cryptographic-security):
//! "organizations should aggressively accelerate their planned transition
//! to post quantum cryptography (PQC), emphasizing and prioritizing
//! high-risk and critical applications and systems."
//!
//! Concretely, a [`Noise<Pattern, Curve, Cipher, Hash>`](noise::Noise)
//! is *zero-sized*: the pattern, curve, cipher, and hash are type
//! parameters, so every message size is an associated `const` and every
//! protocol misuse — a token out of order, a wrong-direction message, a
//! malformed pattern — is a *compile error*, rejected by the type-state
//! and the [`WellFormed`](noise::WellFormed) pattern guard rather than
//! at runtime. Get the handshake wrong and it never builds.
//!
//! # Quickstart
//!
//! Two peers authenticate each other over a post-quantum handshake and
//! exchange an encrypted message in each direction, neither knowing the
//! other's key in advance. Four steps, each one a doctest that compiles
//! and runs. Assembled into a single program it is the `quickstart`
//! example in the repository — `cargo run --example quickstart`.
//!
//! You write the pattern in Noise's own notation together with a concrete
//! suite, and the [`noise!`](crate::noise!) macro generates a type-state
//! state machine for it: one method per handshake message, every message a
//! fixed-size `[u8; N]` known at compile time. It performs **no I/O** —
//! `write_message_N` hands you the bytes and you move them however you
//! already move bytes. See the [`noise!`](crate::noise!) docs for the DSL
//! and the full generated API.
//!
//! You need two crates. `hiss` never picks a random-number generator for
//! you, so the CSPRNG is a dependency you choose and hand in:
//!
//! ```toml
//! [dependencies]
//! hiss = "0.5"
//! rand = "0.10"
//! ```
//!
//! ### 1. Describe the handshake you want
//!
//! This one is `pqXX`: four messages, key agreement by ML-KEM-768,
//! nothing arranged in advance. Both sides end up authenticated, but not
//! at the same moment: the responder is proven by message 4, the
//! initiator by the first transport record it sends afterwards (step 4).
//! ML-KEM keys and ciphertexts are large, so its messages are 1184, 2304,
//! 2320 and 1120 bytes. The wire name, after `as`, must start with `pq`
//! for a post-quantum pattern; it goes on the wire as part of the protocol
//! identity, as [`noise!`](crate::noise!) spells out.
//!
//! ```rust
//! use hiss::noise::{Blake2b, ChaChaPoly, MlKem768};
//!
//! hiss::noise! {
//!     /// Mutual authentication over ML-KEM; neither side pre-knows the other's key.
//!     pub PqXX as "pqXX"<MlKem768, ChaChaPoly, Blake2b> {
//!         -> e
//!         <- ekem, s
//!         -> skem, s
//!         <- skem
//!     }
//! }
//! # fn main() {}
//! ```
//!
//! ### 2. Give each side a long-term key, and decide whom to trust
//!
//! `pqXX` authenticates both parties, so each owns an ML-KEM key pair that
//! outlives the connection; nothing is shared in advance. Keep the public
//! halves: your trust policy — a pin, an enrolment record, an allow-list —
//! is what step 3 checks each peer against. Here it is simply the one key
//! each side expects.
//!
//! ```rust
//! # use hiss::noise::{Blake2b, ChaChaPoly, MlKem768};
//! #
//! # hiss::noise! {
//! #     /// Mutual authentication over ML-KEM; neither side pre-knows the other's key.
//! #     pub PqXX as "pqXX"<MlKem768, ChaChaPoly, Blake2b> {
//! #         -> e
//! #         <- ekem, s
//! #         -> skem, s
//! #         <- skem
//! #     }
//! # }
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! use hiss::noise::HandshakeError;
//! use hiss::provider::{EphemeralOnly, ProviderExt};
//!
//! let mut alice_keys = EphemeralOnly::new(rand::rng());
//! let alice_static = alice_keys.generate::<MlKem768>()?;
//! let alice_pub = alice_keys.public(&alice_static)?;
//!
//! let mut bob_keys = EphemeralOnly::new(rand::rng());
//! let bob_static = bob_keys.generate::<MlKem768>()?;
//! let bob_pub = bob_keys.public(&bob_static)?;
//!
//! // Your trust policy: a pin, an enrolment record, an allow-list. Here, the key we expect.
//! let accept = |ok: bool| match ok {
//!     true => Ok(()),
//!     false => Err(HandshakeError::PeerRejected {
//!         reason: "unknown peer".into(),
//!     }),
//! };
//! # let _ = (&alice_static, &bob_static, &alice_keys, &bob_keys);
//! # let _ = (&alice_pub, &bob_pub, &accept);
//! # Ok(())
//! # }
//! ```
//!
//! ### 3. Run the handshake
//!
//! Each call hands you the bytes to send; moving them — socket, queue,
//! QR code — is yours, because `hiss` does no I/O. The *prologue* is any
//! context both sides already agree on — a protocol version, a channel
//! name — mixed into the handshake so a mismatch fails it; pass `&[]` if
//! you have none.
//!
//! A KEM proves a static key only when its owner uses a secret
//! encapsulated to it, so each side first reads the other's key as a
//! *claim* ([`Claimed`](noise::Claimed)). `read_message_N_with` is where
//! you check it: the closure sees the claimed key, and an `Err` aborts the
//! handshake. `into_unverified()` is the named, unchecked read of a claim
//! — enough to reject on, never to act on. Rejecting a claim is always
//! safe; accepting one is not yet trusting it. Leave the check out and you
//! have an encrypted channel to a stranger. Proof comes later, and it
//! proves only that the peer holds the private half of the key it sent —
//! the key your check already matched to the one you expect: Alice's read
//! of message 4 proves Bob's; Bob finishes first, holding a
//! [`PendingTransport`](noise::PendingTransport), and Alice's first
//! transport record proves hers (step 4).
//!
//! ```rust
//! # use hiss::noise::{Blake2b, ChaChaPoly, MlKem768};
//! #
//! # hiss::noise! {
//! #     /// Mutual authentication over ML-KEM; neither side pre-knows the other's key.
//! #     pub PqXX as "pqXX"<MlKem768, ChaChaPoly, Blake2b> {
//! #         -> e
//! #         <- ekem, s
//! #         -> skem, s
//! #         <- skem
//! #     }
//! # }
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! # use hiss::noise::HandshakeError;
//! # use hiss::provider::{EphemeralOnly, ProviderExt};
//! # let mut alice_keys = EphemeralOnly::new(rand::rng());
//! # let alice_static = alice_keys.generate::<MlKem768>()?;
//! # let alice_pub = alice_keys.public(&alice_static)?;
//! # let mut bob_keys = EphemeralOnly::new(rand::rng());
//! # let bob_static = bob_keys.generate::<MlKem768>()?;
//! # let bob_pub = bob_keys.public(&bob_static)?;
//! # let accept = |ok: bool| if ok { Ok(()) } else {
//! #     Err(HandshakeError::PeerRejected { reason: "unknown peer".into() })
//! # };
//! const PROLOGUE: &[u8] = b"prologue";
//!
//! let (msg1, alice) = PqXX::initiator(alice_keys, PROLOGUE).write_message_1()?;
//! let bob = PqXX::responder(bob_keys, PROLOGUE).read_message_1(&msg1)?;
//! let (msg2, bob) = bob.write_message_2(bob_static)?;
//! // Each `peer` is a claim: reject it unless it is the key you expect; do not act on it yet.
//! let alice = alice.read_message_2_with(&msg2, |peer| accept(peer.into_unverified() == &bob_pub))?;
//! let (msg3, alice) = alice.write_message_3(alice_static)?;
//! let bob = bob.read_message_3_with(&msg3, |peer| accept(peer.into_unverified() == &alice_pub))?;
//! let (msg4, bob) = bob.write_message_4()?; // Bob: a `PendingTransport`; Alice still a claim
//! let mut alice = alice.read_message_4(&msg4)?; // Alice: a `Transport`; Bob is proven
//! # let _ = (&mut alice, &bob);
//! # Ok(())
//! # }
//! ```
//!
//! ### 4. Talk
//!
//! Alice holds a `Transport`. Bob holds a `PendingTransport`: it could
//! already `send`, with only weak forward secrecy until it is confirmed,
//! but it cannot receive — [`confirm`](noise::PendingTransport::confirm)
//! takes Alice's first record, which proves her key, and hands Bob a
//! `Transport`. If `confirm` rejects the record, the session is over: tear
//! it down. `OVERHEAD` is what the authentication tag costs you per
//! message: give `send` a buffer of `plaintext.len() + OVERHEAD`, and
//! `receive` (or `confirm`) one that fits the plaintext. `b"ping"` is 4
//! bytes, so 4 is the size below. One record carries at most 65519 bytes
//! of plaintext — chunk anything larger yourself.
//!
//! ```rust
//! # use hiss::noise::{Blake2b, ChaChaPoly, MlKem768};
//! #
//! # hiss::noise! {
//! #     /// Mutual authentication over ML-KEM; neither side pre-knows the other's key.
//! #     pub PqXX as "pqXX"<MlKem768, ChaChaPoly, Blake2b> {
//! #         -> e
//! #         <- ekem, s
//! #         -> skem, s
//! #         <- skem
//! #     }
//! # }
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! # use hiss::noise::HandshakeError;
//! # use hiss::provider::{EphemeralOnly, ProviderExt};
//! # let mut alice_keys = EphemeralOnly::new(rand::rng());
//! # let alice_static = alice_keys.generate::<MlKem768>()?;
//! # let alice_pub = alice_keys.public(&alice_static)?;
//! # let mut bob_keys = EphemeralOnly::new(rand::rng());
//! # let bob_static = bob_keys.generate::<MlKem768>()?;
//! # let bob_pub = bob_keys.public(&bob_static)?;
//! # let accept = |ok: bool| if ok { Ok(()) } else {
//! #     Err(HandshakeError::PeerRejected { reason: "unknown peer".into() })
//! # };
//! # const PROLOGUE: &[u8] = b"prologue";
//! # let (msg1, alice) = PqXX::initiator(alice_keys, PROLOGUE).write_message_1()?;
//! # let bob = PqXX::responder(bob_keys, PROLOGUE).read_message_1(&msg1)?;
//! # let (msg2, bob) = bob.write_message_2(bob_static)?;
//! # let alice = alice.read_message_2_with(&msg2, |peer| accept(peer.into_unverified() == &bob_pub))?;
//! # let (msg3, alice) = alice.write_message_3(alice_static)?;
//! # let bob = bob.read_message_3_with(&msg3, |peer| accept(peer.into_unverified() == &alice_pub))?;
//! # let (msg4, bob) = bob.write_message_4()?;
//! # let mut alice = alice.read_message_4(&msg4)?;
//! use hiss::noise::Transport;
//!
//! let mut wire = [0u8; 4 + Transport::<PqXX>::OVERHEAD];
//! let mut got = [0u8; 4];
//!
//! let n = alice.send(b"ping", &mut wire)?;
//! let (m, mut bob) = bob.confirm(&wire[..n], &mut got)?; // Bob: a `Transport`; Alice is proven
//! assert_eq!(&got[..m], b"ping");
//!
//! let n = bob.send(b"pong", &mut wire)?;
//! let m = alice.receive(&wire[..n], &mut got)?;
//! assert_eq!(&got[..m], b"pong");
//! # Ok(())
//! # }
//! ```
//!
//! For channel binding or an out-of-band comparison,
//! [`session_id()`](noise::Transport::session_id) on either transport is
//! exactly the Noise handshake hash `h` after the final handshake message:
//! public, and the same on both peers.
//!
//! The repository's `tcp_pqxx_channel` example runs the same `pqXX` over
//! a real socket, and `tcp_pqikpsk1_ceremony` an enrolment ceremony over
//! `pqIKpsk1`. For a peer that speaks classical Noise, declare a classical
//! pattern instead; `tcp_xx_channel` and `tcp_ikpsk1_ceremony` are the
//! classical counterparts.
//!
//! When the Quickstart's pattern or suite does not fit, the [`guide`] says
//! which to use instead, the checks you must write yourself, and what never
//! to do.
//!
//! # Suite and breadth
//!
//! The [`guide`] gives the recommended starting point, pattern and suite, and
//! when to move off it.
//!
//! **There is no default suite.** [`Noise<P, Cu, Ci, H>`](noise::Noise)
//! declares no default type parameters, and a [`noise!`](crate::noise!)
//! declaration that omits `<Curve, Cipher, Hash>` is not a shorthand for
//! one — it is *marker mode*, which generates the pattern marker alone,
//! with no state machine and no wire-size constants. Every usable
//! declaration names all three.
//!
//! For key agreement, **use ML-KEM** with a PQNoise pattern:
//! [`MlKem768`](noise::MlKem768) (ML-KEM-768, NIST security category 3),
//! what the Quickstart uses, for its smaller messages, or
//! [`MlKem1024`](noise::MlKem1024) (ML-KEM-1024, category 5), the larger
//! parameter set, when a peer or a policy requires it; with empty payloads a
//! whole `MlKem1024` handshake is 37% to 44% larger than its `MlKem768`
//! counterpart. Either way the handshake is pure ML-KEM,
//! with no hybrid mode, and PQNoise is not yet a standard; an ML-KEM-768
//! handshake message is 1104 to 3488 bytes. Use a classical curve when the
//! peer speaks classical Noise: [`X25519`](noise::X25519) unless the peer
//! requires another. [`X25519`](noise::X25519) and [`X448`](noise::X448)
//! are the Noise specification's own curves; [`P256`](noise::P256) is the
//! one curve the classical Apple Secure Enclave provider speaks;
//! [`P384`](noise::P384) and [`P521`](noise::P521) are for a peer or a
//! policy that requires a NIST curve above P-256. Like `P256` they are not
//! in the Noise specification, and no other Noise implementation is known
//! to speak them.
//!
//! Both of the specification's ciphers ship. [`ChaChaPoly`](noise::ChaChaPoly)
//! is what the Quickstart uses, it is in the two PQNoise suites on which
//! clatter's frozen vectors pin every pattern `hiss` and clatter share
//! (`MlKem768` / `ChaChaPoly`, over `Sha256` and over the Quickstart's
//! `Blake2b`), and it is what every frozen P-256 vector was generated over;
//! [`AesGcm`](noise::AesGcm) (§12.4) is pinned by the third-party
//! `cacophony` corpus over `25519` and `448` and, with `MlKem1024` and
//! `Sha512`, by clatter's frozen vectors, and is over five
//! times as fast on Apple Silicon, where `cryptoxide` reaches the ARMv8 AES
//! and `pmull` instructions — on every other target its AES-GCM is portable
//! software, and `ChaChaPoly` stays the performance default. The speed has a
//! price in space: [`Cipher`](noise::Cipher) holds each cipher's *expanded*
//! key, so an AES-GCM `CipherState` is 528 bytes on `aarch64` (992 on the
//! portable path) where a `ChaChaPoly` one is 48.
//!
//! All four of the Noise specification's official
//! hashes ship: [`Blake2b`](noise::Blake2b) and [`Sha512`](noise::Sha512) at
//! HASHLEN 64, [`Sha256`](noise::Sha256) and [`Blake2s`](noise::Blake2s)
//! at HASHLEN 32. A fifth, [`Sha384`](noise::Sha384), is for a policy that
//! requires SHA-384. It is not one of the specification's hashes, and its
//! HASHLEN of 48 is outside the specification's 32 or 64. A suite over it
//! interoperates only with an implementation that makes the same choices
//! ([`noise::hash`] says which). **Use `Blake2b`**, as the
//! Quickstart and the examples do. With a classical pattern it is the only
//! hash carrying the full seventeen-pattern frozen P-256 matrix; with a
//! PQNoise pattern clatter's frozen vectors pin the Quickstart's suite
//! (`MlKem768` / `ChaChaPoly` / `Blake2b`) for every pattern the two
//! implementations share, as they do `MlKem768` / `ChaChaPoly` / `Sha256`
//! and `MlKem1024` / `AesGcm` / `Sha512`, and `hiss`'s own round trips run
//! all fourteen patterns on it. Pick another when a peer requires it.
//! `Sha256`, `Sha384`, `Sha512` and `Blake2s` are pinned as primitives
//! against the relevant standard (`Blake2b` has no such vector in-tree), and
//! the specification's four as a classical Noise suite by frozen
//! third-party (`cacophony`) known-answer vectors over `25519` and `448`
//! across all seventeen patterns.
//! If you use `X448`, prefer a 512-bit hash with it (`Blake2b` or
//! `Sha512`), per the specification's §13 guidance; `hiss` recommends the
//! same for `P384` and `P521`.
//!
//! Fourteen **PQNoise** patterns, whose key agreement is ML-KEM
//! ([`MlKem768`](noise::MlKem768), [`MlKem1024`](noise::MlKem1024)) instead
//! of Diffie–Hellman, are markers in [`noise::pattern::pq`]: the thirteen
//! the PQNoise paper defines (pqN, pqNN, pqNK, pqNX, pqKN, pqKK, pqKX,
//! pqXN, pqXK, pqXX, pqIN, pqIK, pqIX) and `pqIKpsk1`, an extension the paper
//! does not define. A marker cannot run a handshake: it has no
//! constructors, and [`Noise<P, Cu, Ci, H>`](noise::Noise) gives only a
//! pattern's sizes and protocol name. Declare the pattern with a suite
//! through [`noise!`], which generates the state machine, as the Quickstart
//! does. Start with pqXX; if the initiator already holds the responder's
//! static key, pqIK takes two handshake messages instead of four: the
//! responder is proven by message 2, the initiator by its first transport
//! record.
//! There is no PQNoise K, X or Kpsk0. Authentication in PQNoise is
//! deferred: in most patterns one side finishes before its peer has proven
//! its static key, and gets a [`PendingTransport`](noise::PendingTransport)
//! to [`confirm`](noise::PendingTransport::confirm) instead of a
//! `Transport`; payloads from a peer not yet proven come as
//! [`Claimed`](noise::Claimed). There is no standard for PQNoise and no
//! standard test vectors; the wire format hiss implements, its own validity
//! rules and what is unproven are in [`docs/pqnoise.md`][pqnoise], shipped
//! with the crate. Randomness hardening is off by default: a handshake draws every
//! coin from the provider's generator, so a predictable RNG costs
//! authentication as well as confidentiality. An opt-in hedged generator
//! ([`provider::Hedged`], with [`provider::HedgedKem`] for PQNoise) is
//! available and unreviewed.
//!
//! Seventeen classical patterns, over elliptic-curve Diffie–Hellman, are
//! provided as markers in
//! [`noise::pattern`] — **all fifteen** of Noise's fundamental patterns plus
//! two PSK variants, each declared the same way, with a suite through
//! [`noise!`]:
//! [`N`](noise::pattern::N), [`K`](noise::pattern::K),
//! [`Kpsk0`](noise::pattern::Kpsk0), [`IKpsk1`](noise::pattern::IKpsk1),
//! [`IK`](noise::pattern::IK), [`NK`](noise::pattern::NK),
//! [`IX`](noise::pattern::IX), [`XK`](noise::pattern::XK),
//! [`NN`](noise::pattern::NN), [`XX`](noise::pattern::XX),
//! [`X`](noise::pattern::X), [`NX`](noise::pattern::NX),
//! [`XN`](noise::pattern::XN), [`KN`](noise::pattern::KN),
//! [`KK`](noise::pattern::KK), [`KX`](noise::pattern::KX), and
//! [`IN`](noise::pattern::IN). One caveat is worth carrying up here:
//! [`IN`](noise::pattern::IN) transmits the **initiator's static key in the
//! clear**, in msg1 before any DH, so a passive observer learns the
//! initiator's identity outright; [`IX`](noise::pattern::IX) does the same,
//! and so do the PQNoise pqIN and pqIX. In Noise's own
//! naming [`X25519`](noise::X25519) and [`X448`](noise::X448)
//! are `25519` and `448`; Ed25519 is reserved for identity and signing
//! rather than the handshake — it does not implement
//! [`DhCurve`](curve::DhCurve) at all, so naming it as a suite's curve is
//! a compile error rather than a protocol name no registry knows.
//!
//! The four one-way patterns (N, K, Kpsk0, X) complete into one-way
//! transports: the sender gets a send-only
//! [`TransportSend`](noise::TransportSend), the recipient a receive-only
//! [`TransportRecv`](noise::TransportRecv) — a one-way recipient must never
//! send (Noise §7.4). For patterns you write yourself, `noise!` also
//! enforces Noise §7.1's message order (the initiator first, then
//! alternating), §7.3 rule 4 and, with a `psk`, §9.3 (see [`noise!`]).
//!
//! # Providers
//!
//! A *provider* is where your private keys live and what performs the key
//! agreement — the handshake does no cryptography of its own. You
//! construct one and hand it to `initiator` / `responder`; it is the
//! `alice_keys` argument in the Quickstart. Two ship with the crate for
//! handshakes; a third, [`MlDsaSigner`](provider::MlDsaSigner), signs with
//! ML-DSA beside the channel and takes no part in a handshake:
//!
//! * [`EphemeralOnly<R>`](provider::EphemeralOnly) — pure software over a
//!   caller-supplied CSPRNG `R`, via `eccoxide`/`cryptoxide`. Works
//!   everywhere, including WASM, and is what the Quickstart uses. The
//!   name means *no built-in persistence*, not "no long-term keys": it
//!   does generate the static key a mutual pattern authenticates you by.
//!   Storing that key between runs, and distributing the public halves
//!   your peers pin, are yours to do.
//! * `AppleSecureEnclave` (Apple platforms) — P-256 keys generated inside
//!   the Secure Enclave and never extractable, for classical handshakes;
//!   software Ed25519 over a hardware-sealed seed. For post-quantum
//!   handshakes, Secure Enclave custody of static ML-KEM keys is the
//!   companion crate `hiss-apple` (macOS and iOS 26 or later).
//! * [`MlDsaSigner<R>`](provider::MlDsaSigner) — software ML-DSA
//!   ([`curve::mldsa`]): key generation and hedged signing, from a
//!   caller-supplied CSPRNG `R`, for ML-DSA-87, the recommended set beside
//!   ML-KEM-1024, and ML-DSA-65. Not a handshake provider: the handshake
//!   never signs.
//!
//! For a static ML-KEM key, store
//! [`to_seed()`](curve::mlkem::MlKem768PrivateKey::to_seed) (64 bytes: the
//! private key) as a secret, in an OS keystore or a file with mode 0600
//! excluded from backups; at start-up, rebuild the key with `from_seed` and
//! compare it with what you pinned at enrolment, somewhere the seed's store
//! cannot rewrite: its public key, and a digest of the whole seed, since the
//! seed's second half does not show in the public key. `to_seed`'s
//! documentation shows how. A responder that reuses one static key across
//! handshakes can keep a single copy of it: hold the key in a
//! [`SharedKemStatic`](provider::SharedKemStatic), wrap each handshake's
//! provider in [`SharedKem`](provider::SharedKem), and give each handshake a
//! [`handle()`](provider::SharedKemStatic::handle).
//! [`duplicate()`](curve::mlkem::MlKem768PrivateKey::duplicate) is the other
//! way, at one more copy of the secret per handshake in flight.
//!
//! A backend `hiss` has never heard of — an HSM, a cloud KMS, a key store
//! you already have — plugs in by implementing the provider traits,
//! without touching the Noise core:
//!
//! * [`CryptoKeyProvider<C: Curve>`](provider::CryptoKeyProvider) is the
//!   key-generation base.
//! * [`DhProvider<C: DhCurve>`](provider::DhProvider) adds the ECDH the
//!   classical handshake actually consumes.
//! * [`KemProvider<C: KemCurve>`](provider::KemProvider) (`encapsulate`,
//!   `decapsulate`) is what a PQNoise handshake's `ekem`/`skem` tokens
//!   call instead.
//! * [`SigningProvider`](provider::SigningProvider) covers identity
//!   signing, which lives *around* the channel rather than inside the
//!   Noise handshake.
//!
//! A handshake takes only these synchronous traits. The `*Async` traits
//! ([`DhProviderAsync`](provider::DhProviderAsync) and its siblings) are
//! for code of your own that awaits a backend directly; no handshake takes
//! them, so a backend whose calls suspend backs a handshake only by
//! blocking inside the synchronous ones.
//!
//! A classical handshake key-agrees **only via raw Diffie–Hellman**, so a
//! backend can carry the channel only if it will hand back the shared
//! secret. One that can sign but never expose a DH result fits the
//! identity layer instead. A PQNoise handshake has the same requirement of
//! its KEM: `decapsulate` must hand back the shared secret.
//!
//! # Security posture
//!
//! These hold whatever provider you use:
//!
//! * Noise's 65535-byte message-length limit holds for every message. A
//!   `noise!` declaration fixes each handshake message's size, and one
//!   that would exceed the limit fails to compile; at run time the cipher
//!   state checks every field it encrypts or decrypts, transport records
//!   included.
//! * Peer public keys are parsed and validated by `hiss` before a
//!   provider sees them — an ML-KEM encapsulation key by FIPS 203's length
//!   and modulus checks (§7.2); operations on attacker-supplied keys and
//!   points return `Result` rather than panicking.
//! * Secret material is zeroised on drop (see [`zeroize`]) — pre-shared
//!   keys, shared secrets, cipher and symmetric state, and the datagram
//!   receive ratchet — and no provider is required to make its private
//!   key `Clone`.
//! * The Noise `25519` and `448` curves perform no low-order or
//!   contributory-key check — per the spec (and RFC 7748) a low-order
//!   peer key yields an all-zero secret rather than an error.
//!
//! Everything else — whether scalar multiplication is constant-time,
//! deterministic signing, what happens to a private key — belongs to the
//! backend that computes it, and does not transfer between backends. On
//! this release `hiss` makes no constant-time claim for the software P-256,
//! P-384 and P-521 backend. See [`provider`](provider#security-posture)
//! for the per-provider posture.
//!
//! This crate has **not** been independently audited and is pre-1.0.
//!
//! # Feature flags
//!
//! There is one, and it only picks a backend for a primitive — no feature
//! turns any of this crate's API on or off.
//!
//! * `x25519-cryptoxide` (**default**) — back X25519's software DH with
//!   `cryptoxide`'s `x25519` (the faster backend). Build with
//!   `--no-default-features` to fall back to `eccoxide`'s `x25519`; output
//!   is byte-for-byte identical, so this only changes which dependency
//!   carries the primitive.
//!
//! # Modules
//!
//! * **[`curve`]** — Key-agreement math and key/handle types:
//!   ML-KEM-768 and ML-KEM-1024 ([`curve::mlkem`]), the
//!   key-encapsulation mechanisms of PQNoise suites
//!   ([`noise::pattern::pq`]); ECDH on NIST P-256 (secp256r1), P-384,
//!   P-521, X25519 and X448; signatures with ML-DSA-87 and ML-DSA-65
//!   ([`curve::mldsa`], FIPS 204), then P-256 (ECDSA) and Ed25519; plus
//!   the [`Curve`](curve::Curve) trait tying them to the type-level
//!   protocol.
//!
//! * **[`provider`]** — the backends that *perform* a curve's
//!   operations: [`EphemeralOnly`](provider::EphemeralOnly) (pure
//!   software, via `eccoxide`/`cryptoxide`) and, on Apple platforms,
//!   `AppleSecureEnclave` (P-256 in the Secure Enclave, for classical
//!   handshakes; software Ed25519 with a hardware-sealed seed), for
//!   handshakes; and [`MlDsaSigner`](provider::MlDsaSigner) (software
//!   ML-DSA key generation and hedged signing, beside the channel).
//!
//! * **[`mod@noise`]** — Compile-time Noise protocol descriptor. Encodes
//!   the handshake pattern, curve, cipher, and hash as zero-sized
//!   types so all buffer sizes and operations are known at
//!   monomorphisation time.
//!
//! * **[`guide`]** — Choosing a handshake and a suite: no code, a page of
//!   documentation.
//!
//! * **[`psk`]** — Pre-shared keys for the `*psk*` patterns
//!   ([`PqIKpsk1`](noise::pattern::pq::PqIKpsk1), and for peers that speak
//!   classical Noise [`Kpsk0`](noise::pattern::Kpsk0) and
//!   [`IKpsk1`](noise::pattern::IKpsk1)): a fixed-size [`Psk`](psk::Psk)
//!   mixed into the handshake hash.
//!
//! * **[`zeroize`]** — Volatile zeroing of secret material.
//!   Prevents the compiler from eliding zero-fills via
//!   `ptr::write_volatile` and a compiler fence.
//!
//! Plus one re-export, [`rand_core`] — the exact version whose
//! `CryptoRng` this crate's public bounds name, so a consumer can name it
//! too.
//!
//! Internal modules (not re-exported):
//!
//! * `asn1` — Minimal ASN.1 DER reader (and test-only writer) used
//!   to decode ECDSA signatures produced by Apple's Security
//!   framework, which returns them in X9.62 / DER format rather
//!   than raw `(r, s)` bytes.
//!
//! [noise]: https://noiseprotocol.org/
//! [pqnoise]: https://github.com/primetype/hiss/blob/main/docs/pqnoise.md
//!

#![warn(missing_docs)]
#![cfg_attr(docsrs, feature(doc_cfg))]

// The code emitted by `noise!` references `::hiss::…` paths so it works in
// any downstream crate; this self-alias makes those paths resolve when the
// macro is invoked *inside* hiss itself (the built-in patterns).
extern crate self as hiss;

// The DER codec (`ASN1Reader`/`ASN1Writer`) is Apple/test-only, but its error
// type `Asn1Error` is part of the public `curve::p256::Error` enum on every
// platform, so the module itself is always compiled (the codec is gated inside).
mod asn1;
pub mod curve;
pub mod noise;
pub mod provider;
pub mod psk;
pub mod zeroize;

#[doc = include_str!("../docs/choosing.md")]
pub mod guide {}

// The unit tests that replay vendored vectors read them through the same
// helper as the integration tests: the vectors are in the repository, not in
// the published crate, and that helper alone decides what a missing one means.
#[cfg(test)]
#[path = "../tests/common/vectors.rs"]
mod test_vectors;

/// The [`rand_core`] version this crate compiled against, re-exported.
///
/// `hiss` names `rand_core`'s traits in its *public* bounds —
/// [`EphemeralOnly<R>`](provider::EphemeralOnly)'s and
/// [`MlDsaSigner<R>`](provider::MlDsaSigner)'s provider impls,
/// [`Psk::generate`](psk::Psk::generate), and every
/// `*PrivateKey::generate` all take an `R: rand_core::CryptoRng`. Those
/// bounds are only satisfiable by an RNG from the *same* `rand_core`:
/// two major versions in one dependency graph are two unrelated traits,
/// with no bridging impl, and the mismatch surfaces as an unsatisfied
/// `CryptoRng` bound rather than as a version error.
///
/// Re-exporting it makes that version nameable — write
/// `hiss::rand_core::CryptoRng` in your own bounds and you cannot pick
/// the wrong one. It also tells a consumer which `rand` to reach for
/// without reading `hiss`'s manifest: `rand_core` 0.10 is what
/// `rand = "0.10"` carries.
pub use rand_core;

/// Define a Noise handshake in the specification's own pattern notation.
///
/// The DSL is under [Syntax](#syntax) and the generated API under
/// [What is generated](#what-is-generated), below the examples.
///
/// Naming a suite generates a documented, sans-io state machine with
/// fixed-size messages; omitting it defines a suite-generic pattern
/// marker (how [`noise::pattern`]'s built-ins are defined).
///
/// # The name on the wire
///
/// The name after `as` is the wire name: the pattern part of
/// `Noise_<wire name>_<KEM>_<cipher>_<hash>`, which seeds the initial
/// handshake hash. A PQNoise pattern's wire name must start with `pq`, so
/// it is given after `as` rather than taken from the type — a Rust type
/// named `pqXX` would trip the naming lints — and `hiss` reserves the wire
/// names of the PQNoise patterns it ships for their tokens: a `pqXX` with
/// other tokens is a compile error (classical names are not policed). So
/// the type can be named for what the channel is for.
///
/// ```rust
/// use hiss::noise::{Blake2b, ChaChaPoly, MlKem768};
///
/// hiss::noise! {
///     /// Enrolment channel between a device and the server it was enrolled with.
///     pub Ceremony as "pqIKpsk1"<MlKem768, ChaChaPoly, Blake2b> {
///         <- s
///         ...
///         -> skem, e, s, psk
///         <- ekem, skem
///     }
/// }
///
/// // Noise_pqIKpsk1_MLKEM768_ChaChaPoly_BLAKE2b: the type says what it is for,
/// // the wire name says what it is.
/// # fn main() {
/// assert_eq!(<Ceremony as hiss::noise::Pattern>::NAME, "pqIKpsk1");
/// assert_eq!(Ceremony::MSG1_SIZE, 3488);
/// # }
/// ```
///
/// A classical pattern, for peers that speak classical Noise, can be given
/// a wire name after `as` too. Without
/// one, its identifier becomes the pattern's `NAME`, and that is what goes
/// into the Noise protocol name — `Noise_<name>_<curve>_<cipher>_<hash>`.
/// So declaring `pub Ceremony<…>` over an `IKpsk1` token sequence yields
/// `Noise_Ceremony_25519_ChaChaPoly_BLAKE2b`. That is perfectly
/// self-consistent: two peers both built this way will talk to each other,
/// and every round-trip test will pass. It will not interoperate with any
/// other Noise implementation.
///
/// **Give a classical pattern its pattern's name** — as the identifier,
/// or after `as`. If you want a name describing what the channel is *for*,
/// put the pattern's name after `as`, or make the name a type alias.
///
/// ```rust
/// use hiss::noise::{Blake2b, ChaChaPoly, X25519};
///
/// hiss::noise! {
///     /// Ceremony channel between two enrolled devices.
///     pub IKpsk1<X25519, ChaChaPoly, Blake2b> {
///         <- s
///         ...
///         -> e, es, s, ss, psk
///         <- e, ee, se
///     }
/// }
///
/// // Noise_IKpsk1_25519_ChaChaPoly_BLAKE2b — say what it is for over here.
/// type Ceremony = IKpsk1;
///
/// # fn main() {
/// assert_eq!(<Ceremony as hiss::noise::Pattern>::NAME, "IKpsk1");
/// # }
/// ```
///
/// # Message sizes are types, not lengths
///
/// `read_message_N` takes `&[u8; MSGn_SIZE]`, so a buffer of the wrong
/// length is rejected by the compiler rather than at run time — there is no
/// short-read or trailing-garbage case to handle, because neither can be
/// constructed:
///
/// ```compile_fail
/// use hiss::noise::{Blake2b, ChaChaPoly, MlKem768};
/// use hiss::provider::EphemeralOnly;
///
/// hiss::noise! {
///     pub PqNN as "pqNN"<MlKem768, ChaChaPoly, Blake2b> { -> e <- ekem }
/// }
///
/// fn main() {
///     let truncated = [0u8; 8];
///     // error[E0308]: mismatched types — expected `&[u8; 1184]`, found `&[u8; 8]`
///     let _ = PqNN::responder(EphemeralOnly::new(rand::rng()), &[])
///         .read_message_1(&truncated);
/// }
/// ```
///
/// The same call with a buffer of the right length compiles:
///
/// ```rust
/// use hiss::noise::{Blake2b, ChaChaPoly, MlKem768};
/// use hiss::provider::EphemeralOnly;
///
/// hiss::noise! {
///     pub PqNN as "pqNN"<MlKem768, ChaChaPoly, Blake2b> { -> e <- ekem }
/// }
///
/// fn main() {
///     let msg1 = [0u8; PqNN::MSG1_SIZE];
///     let _ = PqNN::responder(EphemeralOnly::new(rand::rng()), &[])
///         .read_message_1(&msg1);
/// }
/// ```
///
/// # Example: a `pqIKpsk1` ceremony, both roles
///
/// The whole generated API of a post-quantum pattern in one program: the
/// two constructors, one method per handshake message, the PSK lookup, and
/// the confirmation that ends the deferred authentication. Only the
/// sockets are missing — `msg1` and `msg2` are the bytes you would put on
/// the wire.
///
/// `pqIKpsk1` is `pqIK` with a `psk` after the device's `s`. It is an
/// extension the PQNoise paper does not define, and it has no security
/// proof (see [`docs/pqnoise.md`](https://github.com/primetype/hiss/blob/main/docs/pqnoise.md)). The hub's
/// `read_message_1_with` takes a lookup over the identity the device
/// *claims*: it returns the PSK enrolled for that key, or an `Err` that
/// aborts the handshake. The claim is not proof. The key that encrypts the
/// device's `s` precedes the `psk`, so the device's identity gets no
/// protection from the PSK, and the device proves its static key only with
/// its first transport record. So the device completes into a `Transport`
/// (message 2 proves the hub), the hub into a
/// [`PendingTransport`](noise::PendingTransport), and
/// [`confirm`](noise::PendingTransport::confirm) on the device's first
/// record proves the device and hands the hub a `Transport`. Message 1
/// carries an 8-byte request (`[8]`), which the hub reads as a
/// [`Claimed`](noise::Claimed) value and releases with
/// [`vouch`](noise::Transport::vouch) only after `confirm`. The hub could
/// also read message 1 in two calls, `read_message_1_intro` and
/// `complete(&psk)`, to choose the PSK across turns of its own event loop;
/// that proves nothing more than the one-shot read.
///
/// ```rust
/// use hiss::noise::{Blake2b, ChaChaPoly, HandshakeError, MlKem768, Transport};
/// use hiss::provider::{EphemeralOnly, ProviderExt};
/// use hiss::psk::Psk;
///
/// hiss::noise! {
///     /// Enrolment channel between a device and the hub it was enrolled with.
///     pub Ceremony as "pqIKpsk1"<MlKem768, ChaChaPoly, Blake2b> {
///         <- s
///         ...
///         -> skem, e, s, psk [8]
///         <- ekem, skem
///     }
/// }
///
/// const PROLOGUE: &[u8] = b"ceremony v1";
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// // Enrolment, done out of band: the device holds the hub's static public
/// // key, and the hub holds the device's public key with the PSK it issued.
/// let mut hub_keys = EphemeralOnly::new(rand::rng());
/// let hub_static = hub_keys.generate::<MlKem768>()?;
/// let hub_public = hub_keys.public(&hub_static)?;
/// let mut device_keys = EphemeralOnly::new(rand::rng());
/// let device_static = device_keys.generate::<MlKem768>()?;
/// let device_public = device_keys.public(&device_static)?;
/// let psk = Psk::generate(rand::rng());
/// let enrolment = [(device_public.clone(), psk.clone())];
///
/// // The device — initiator. It knows `hub_public` up front (`<- s`).
/// let device = Ceremony::initiator(device_keys, PROLOGUE, hub_public);
/// // Its payload has no forward secrecy: nothing confidential goes there.
/// let (msg1, device) = device.write_message_1(device_static, &psk, b"get-time")?;
///
/// // The hub — responder. The closure runs once msg1's `s` decrypts and
/// // picks the PSK by the identity the device *claims*; a wrong PSK fails
/// // the handshake. The claim is not proof: nothing here trusts it, and the
/// // request it sent is a claim too.
/// let hub = Ceremony::responder(hub_keys, PROLOGUE, hub_static)?;
/// let (request, hub) = hub.read_message_1_with(&msg1, |claimed| {
///     let device = claimed.into_unverified();
///     enrolment
///         .iter()
///         .find(|(enrolled, _)| enrolled == device)
///         .map(|(_, psk)| psk.clone())
///         .ok_or_else(|| HandshakeError::PeerRejected {
///             reason: "device not enrolled".into(),
///         })
/// })?;
///
/// // Last message. The device reads it into a `Transport`: the hub is proven.
/// // The hub finishes with the device's key still a claim — a `PendingTransport`.
/// let (msg2, hub) = hub.write_message_2()?;
/// let mut device = device.read_message_2(&msg2)?;
///
/// // The device's first record proves its key; `confirm` hands the hub a `Transport`.
/// let mut wire = [0u8; 5 + Transport::<Ceremony>::OVERHEAD];
/// let mut got = [0u8; 5];
/// let n = device.send(b"hello", &mut wire)?;
/// let (m, hub) = hub.confirm(&wire[..n], &mut got)?;
/// assert_eq!(&got[..m], b"hello");
/// assert_eq!(hub.remote_static(), Some(&device_public));
/// // Only now is the request released, and acted on.
/// let request = hub.vouch(request)?;
/// assert_eq!(&request, b"get-time");
/// # Ok(())
/// # }
/// ```
///
/// # Example: a classical `IKpsk1` ceremony, both roles
///
/// For a peer that speaks classical Noise, the same ceremony over `IKpsk1`.
/// The whole generated API in one program: the two constructors, one
/// method per handshake message, and the identity hook where the hub
/// decides whether it knows the device that just named itself. Only the
/// sockets are missing — `msg1` and `msg2` are the bytes you would put on
/// the wire. `read_message_1_with` is IKpsk1's signature move: the `s`
/// token reveals the device *before* the `psk` token needs a key, so the
/// PSK parameter becomes a lookup over the identity just revealed, and an
/// `Err` from it aborts before any `Transport` exists.
///
/// ```rust
/// use hiss::noise::{Blake2b, ChaChaPoly, HandshakeError, Transport, X25519};
/// use hiss::provider::{EphemeralOnly, ProviderExt};
/// use hiss::psk::Psk;
///
/// hiss::noise! {
///     /// Ceremony channel between two enrolled devices.
///     pub IKpsk1<X25519, ChaChaPoly, Blake2b> {
///         <- s
///         ...
///         -> e, es, s, ss, psk
///         <- e, ee, se
///     }
/// }
///
/// const PROLOGUE: &[u8] = b"ceremony v1";
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// // Enrolment, done out of band: the device holds the hub's static public
/// // key and a PSK the hub can find again from the device's identity.
/// let mut hub_keys = EphemeralOnly::new(rand::rng());
/// let hub_static = hub_keys.generate::<X25519>()?;
/// let hub_public = hub_keys.public(&hub_static)?;
/// let mut device_keys = EphemeralOnly::new(rand::rng());
/// let device_static = device_keys.generate::<X25519>()?;
/// let device_public = device_keys.public(&device_static)?;
/// let psk = Psk::generate(rand::rng());
/// let enrolment = [(device_public, psk.clone())];
///
/// // The device — initiator. It knows `hub_public` up front (`<- s`).
/// let device = IKpsk1::initiator(device_keys, PROLOGUE, hub_public);
/// let (msg1, device) = device.write_message_1(device_static, &psk)?;
///
/// // The hub — responder. The closure runs the moment msg1's `s` token
/// // decrypts, and picks the PSK for that device (or refuses it).
/// let hub = IKpsk1::responder(hub_keys, PROLOGUE, hub_static)?;
/// let hub = hub.read_message_1_with(&msg1, |device| {
///     enrolment
///         .iter()
///         .find(|(enrolled, _)| enrolled == device)
///         .map(|(_, psk)| psk.clone())
///         .ok_or_else(|| HandshakeError::PeerRejected {
///             reason: "device not enrolled".into(),
///         })
/// })?;
/// assert_eq!(hub.remote_static(), &device_public);
///
/// // Last message: both sides come out holding a `Transport`.
/// let (msg2, mut hub) = hub.write_message_2()?;
/// let mut device = device.read_message_2(&msg2)?;
///
/// let mut wire = [0u8; 5 + Transport::<IKpsk1>::OVERHEAD];
/// let mut got = [0u8; 5];
/// let n = device.send(b"hello", &mut wire)?;
/// let m = hub.receive(&wire[..n], &mut got)?;
/// assert_eq!(&got[..m], b"hello");
/// # Ok(())
/// # }
/// ```
pub use hiss_macros::noise;
