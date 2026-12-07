//! Proc-macro companion to the [`hiss`](https://docs.rs/hiss) crate.
//!
//! This crate provides exactly one macro, [`noise!`](macro@noise): it
//! takes a Noise handshake pattern written in the notation of the
//! [Noise specification](https://noiseprotocol.org/noise.html), plus
//! PQNoise's `ekem` / `skem` tokens for post-quantum handshakes over
//! ML-KEM, and a concrete suite, and generates a pair of documented, sans-io,
//! type-state handshake state machines for it.
//!
//! Use it through the `hiss` crate, which re-exports it as `hiss::noise!`
//! — the generated code references `::hiss` paths
//! and needs that crate in scope.

mod codegen;
mod parse;

use proc_macro::TokenStream;
use syn::parse_macro_input;

/// Generate a sans-io Noise handshake from its pattern, written in the
/// notation of the Noise specification.
///
/// # Syntax
///
/// ```text
/// noise! {
///     /// Doc comments become the docs of the generated pattern type.
///     pub Ceremony as "pqIKpsk1"<MlKem768, ChaChaPoly, Blake2b> {
///         <- s
///         ...
///         -> skem, e, s, psk
///         <- ekem, skem
///     }
/// }
/// ```
///
/// The three angle-bracketed types are the suite — the key agreement (an
/// ML-KEM parameter set, `MlKem768` or `MlKem1024`, for a PQNoise pattern;
/// a DH curve for a classical one), the AEAD cipher and the hash, e.g.
/// `hiss::noise::{MlKem768, ChaChaPoly, Blake2b}`. The name after `as` is
/// the wire name (see PQNoise patterns below); `pqIKpsk1` is an extension
/// the PQNoise paper does not define, and it has no security proof (see
/// [`docs/pqnoise.md`][pqnoise] in `hiss`).
/// The suite types must be concrete: that is what lets every handshake message be
/// a fixed-size `[u8; N]` computed at compile time. Lines before `...`
/// are pre-messages (keys known before the handshake); lines after it
/// are the handshake messages. A pattern with no pre-messages (`NN`,
/// `XX`, …) simply omits the `...`. When both parties have a pre-message,
/// the initiator's (`->`) is written first; the other order is rejected.
/// Noise §7.1: "If both parties have a pre-message, the initiator's is
/// listed first, and hashed first", and the generated constructors hash
/// pre-message keys in the order written.
///
/// A handshake message line may end with a bracketed byte length —
/// `-> skem, e, s [12]` — declaring a fixed-size **application
/// payload** carried in that message's tail (Noise sanctions a payload
/// on every handshake message; the suffix is this DSL's one extension
/// to the specification's notation, whose tables leave payloads
/// implicit).
///
/// # What is generated
///
/// For a pattern named `P` the macro emits, at the invocation site:
///
/// * `struct P` — the pattern marker, implementing `hiss`'s `Pattern`
///   and `Protocol` traits, with `P::MSG1_SIZE`, `P::MSG2_SIZE`, …
///   consts giving the exact wire size of every handshake message;
/// * one constructor per role — `P::initiator(provider, prologue, …)` /
///   `P::responder(provider, prologue, …)`, whose extra parameters are
///   exactly the pre-message keys the pattern requires of that role —
///   and then **one method per handshake message**
///   (`write_message_1`, `read_message_2`, …), each taking exactly the
///   key material its tokens consume. One state type per message per
///   role, generic only over the crypto provider; calling messages out
///   of order is a compile error. Keys the handshake has established —
///   the ephemerals, the peer's revealed static identity — are
///   observable through accessors (`remote_static()`, …) generated
///   only on the states where the key is guaranteed present;
/// * a compile-time assertion of `hiss`'s `WellFormed` guard, so a
///   pattern violating Noise §7.3 (a DH over a key not yet transmitted,
///   a re-sent key, a never-keyed cipher) fails to build.
///
/// The macro itself checks, in marker and suite mode, with the error at
/// the offending token, the message order, the structure that guard
/// checks, and two rules about *encryption*:
///
/// * **Noise §7.1**: "The first actual handshake message is sent from the
///   initiator to the responder. The next message is sent from the
///   responder, the next from the initiator, and so on in alternating
///   fashion." A pattern is written in canonical form: its first message
///   is `->`.
/// * **Noise §7.3 rules 1 and 2**, as the `WellFormed` guard folds them:
///   a DH token needs both its keys already sent (a static may come from
///   a pre-message), and each party sends its `e` and its `s` at most once,
///   pre-messages included. A pattern that never keys the cipher (no DH
///   token and no `psk`) is reported at its name. The generated
///   `WellFormed` assertion stays, as a backstop.
/// * **Noise §7.3 rule 4**: "After performing a DH between a remote
///   public key (either static or ephemeral) and the local static key,
///   the local party must not call ENCRYPT() unless it has also
///   performed a DH between its local ephemeral key and the remote public
///   key."
/// * **Noise §9.3**, for a pattern with a `psk`: "A party may not send any
///   encrypted data after it processes a "psk" token unless it has
///   previously sent an ephemeral public key (an "e" token), either before
///   or after the "psk" token."
///
/// A party calls `ENCRYPT()` for an `s` it sends under a keyed cipher, for
/// the tail of every message it sends under a keyed cipher (an empty
/// payload still has a tag), and for its transport messages. A one-way
/// pattern (a single message) completes into a send-only `TransportSend`
/// for the sender and a receive-only `TransportRecv` for the recipient,
/// which never sends (Noise §7.4).
///
/// In suite mode, where every message's size is known, the macro also
/// holds each handshake message to **Noise §3**: "All Noise messages are
/// less than or equal to 65535 bytes in length." A declaration whose `[N]`
/// payload takes a message past it fails to build, with an error at the
/// declaration naming the message, as a KEM pattern's does (below).
///
/// The generated states perform **no I/O**: `write_message_N` returns
/// the finished message as a `[u8; P::MSGn_SIZE]`, and `read_message_N`
/// borrows the incoming `&[u8; P::MSGn_SIZE]` for the duration of the
/// call. Framing and transporting the messages is the caller's job.
///
/// For a message declared with a `[N]` payload suffix, the writer takes
/// `payload: &[u8; N]` as its last parameter (the payload is the tail)
/// and the reader returns the recovered `[u8; N]` by value alongside
/// the next state; `MSGn_SIZE` grows by exactly `N`. Whether the
/// payload is encrypted is **positional** — it depends on whether the
/// cipher is keyed when that message's tail closes, and by what — and the
/// generated method docs state the concrete property per message:
/// encrypted under a secret, in the clear, or (in a pattern with a `psk`,
/// after an `e` but before any DH, KEM secret or the PSK itself) under a
/// key computed from public values only, which is cleartext in all but
/// form.
///
/// PSKs are plain `&Psk` parameters. When a *received* message reveals
/// the peer's static (`s`) before its `psk` token — IKpsk1's signature
/// move — an additional `read_message_N_with` variant is generated
/// whose PSK parameter is a lookup closure over the just-revealed
/// identity, for deployments that select a per-peer PSK (or reject
/// unknown peers) at exactly that point.
///
/// Every other *received* message that reveals the peer's static gets a
/// `read_message_N_with` variant whose closure receives the
/// just-revealed identity and returns `Ok(())` to accept the peer, or
/// an error (e.g. `HandshakeError::PeerRejected`) to abort. The closure
/// fires as soon as the static is decrypted, **before** the message's
/// remaining DH tokens are computed: on the final message a role
/// receives (XX's, X's, or IX's last) that is the last moment before
/// the handshake completes (into a `Transport`, or X's receive-only
/// `TransportRecv`); on an earlier message
/// (IK's first) it rejects an unwanted peer before spending further
/// provider work. (A read with a PSK lookup keeps that form instead:
/// the lookup closure is already the identity hook.)
///
/// # PQNoise (KEM) patterns
///
/// Two tokens, `ekem` and `skem`, write a PQNoise pattern, whose key
/// agreement is a key-encapsulation mechanism (ML-KEM) instead of
/// Diffie–Hellman: `ekem` encapsulates to the recipient's ephemeral and `skem` to the
/// recipient's static. A pattern uses DH tokens or KEM tokens, never
/// both, and a KEM pattern's suite names a KEM (`MlKem768`,
/// `MlKem1024`) where a DH pattern names a curve. Its wire name, which
/// must be `pq` followed by an uppercase letter, is given after `as`,
/// since a type named `pqIK` would fail the usual naming lints. hiss
/// defines that namespace, so a KEM pattern under the wire name of one it
/// ships (`pqIK`, `pqXX`, …) must have that pattern's tokens. (Classical
/// names are the Noise specification's and are not policed: a custom DH
/// pattern under a standard name with other tokens compiles and misnames
/// itself on the wire.)
///
/// ```text
/// noise! {
///     pub PqIK as "pqIK"<MlKem768, ChaChaPoly, Blake2b> {
///         <- s
///         ...
///         -> skem, e, s [32]
///         <- ekem, skem
///     }
/// }
/// ```
///
/// KEM patterns are checked against further rules at expansion — each
/// `ekem`/`skem` has a target; each party sends its `e` and its `s` at
/// most once; one `ekem` per ephemeral; every static is challenged by a
/// later `skem`; a party never encrypts before mixing fresh key material
/// of its own; tokens in the order `ekem`, `skem`, `e`/`s`; messages
/// alternate; each message at most 65535 bytes — with an error pointing
/// at the offending token where there is one. The generated API
/// differs where authentication is deferred: a role whose handshake ends
/// before its peer has proven its static key completes into a
/// `PendingTransport`, which a `confirm` of the peer's first record turns
/// into a `Transport`; a peer key or payload that is only claimed comes
/// wrapped in `Claimed`, released by `Transport::vouch`; a first message
/// ending in an `s` (or `s, psk`) that follows an `skem` (pqIK, pqIKpsk1)
/// can also be read in two calls, `read_message_1_intro` (which returns
/// the claimed static) and `complete`; and the one-way `pqN` yields a
/// send-only and a receive-only transport. The token processing, rules
/// and per-pattern properties are specified in
/// [`docs/pqnoise.md`][pqnoise], shipped with the `hiss` crate.
///
/// # Limitations
///
/// * The generated code names the runtime crate `::hiss`. A dependency
///   renamed in `Cargo.toml` (`h = { package = "hiss", … }`) does not
///   expand; keep the name `hiss`.
/// * The generated methods' parameters are named `message`, `payload`,
///   `provider`, `prologue`, `static_key`, `remote_static`, `psk` and
///   `verify` (the identity hook of a `_with` read) — the names their docs
///   use. A parameter name is a pattern, and a pattern
///   naming a constant in scope refers to that constant: a lowercase
///   `const`, `static` or unit struct of one of those names, visible at
///   the invocation site, makes the expansion fail to compile. Rename it
///   or invoke `noise!` in a module that does not import it. The
///   generated bodies' own locals are `__hiss_`-prefixed, the key-provider
///   generic of every generated state is `__HissCP`, and every prelude
///   item is named by absolute path, so shadowing those is harmless.
/// * Outer attributes on the pattern (inside the invocation) go on the
///   generated pattern type, except `#[cfg(…)]`, which goes on every item
///   the invocation generates: the type, its impls and its state machines.
///   Any other attribute, `#[cfg_attr(…)]` included, reaches the pattern
///   type alone; to apply one to everything, put the invocation in a module
///   that carries it.
/// * A token appears at most once per message, `psk` included: two PSK
///   modifiers that land on the same message (Noise allows a `psk` token
///   "one or more times" in a pattern) are not expressible.
///
/// # Example
///
/// The worked example — a `pqIKpsk1` ceremony (and its classical `IKpsk1`
/// counterpart), both roles in one program, the PSK lookup keyed on the
/// identity msg1 claims, and the transports that come out of it — is a
/// doctest that compiles and runs. It hangs
/// off `hiss`'s re-export of this macro, [`hiss::noise!`], and so sits
/// further up that page.
///
/// It is there rather than here because a doctest can only exercise
/// generated code where the runtime types are, and this crate cannot
/// depend on `hiss` — `hiss` depends on this one. Runnable programs in
/// the repository cover the same ground: `examples/quickstart.rs`
/// (`pqXX`, both roles in one process), `examples/tcp_pqxx_channel.rs`
/// and `examples/tcp_pqikpsk1_ceremony.rs` (over a socket), and their
/// classical counterparts `examples/tcp_xx_channel.rs` and
/// `examples/tcp_ikpsk1_ceremony.rs`.
///
/// Each type this macro generates also carries its own walkthrough: a
/// `# Usage` section, per role, written against that pattern's messages
/// — and likewise a doctest that compiles, provided the suite is
/// written as `hiss::noise`'s own type names (`X25519`, `X448`, `P256`,
/// `P384`, `P521`, `MlKem768`, `MlKem1024`, `ChaChaPoly`, `AesGcm`,
/// `Blake2b`, `Blake2s`, `Sha256`, `Sha384`, `Sha512`) or as paths starting
/// `hiss::`. Any other spelling still gets the walkthrough, as an
/// uncompiled sketch. A KEM pattern's walkthrough shows its deferred
/// authentication: `claimed_static()` for a peer key not yet proven,
/// `Claimed` keys in identity hooks and PSK lookups, `confirm` on a
/// pending side, `vouch` for `Claimed` payloads, the one-way halves, and
/// — where message 1 can be read in two calls — a third, staged
/// walkthrough.
///
/// [`hiss::noise!`]: https://docs.rs/hiss/latest/hiss/macro.noise.html
/// [pqnoise]: https://github.com/primetype/hiss/blob/main/docs/pqnoise.md
#[proc_macro]
pub fn noise(input: TokenStream) -> TokenStream {
    let input = parse_macro_input!(input as parse::NoiseInput);
    codegen::expand(&input).into()
}
