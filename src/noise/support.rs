//! Support surface for `hiss-macros`-generated handshake code.
//!
//! **Not public API.** Everything in this module is `#[doc(hidden)]` and
//! exists only so that the code emitted by the `noise!` macro — which
//! expands *inside the caller's crate* — can reach the crate-private
//! handshake engine ([`HandshakeInner`], the per-token crypto in the
//! private `process` module). Semver does not cover this module; it
//! moves in lockstep with `hiss-macros`.
//!
//! # Shape
//!
//! The macro generates *sans-io* state machines: every handshake message
//! is a caller-visible `[u8; N]` whose size the macro derives from the
//! [`WireSize`](super::tokens::WireSize) consts. The helpers here
//! therefore speak plain byte slices — the send-side helpers write into
//! `&mut [u8]` and return the byte count written, the receive-side
//! helpers parse from `&[u8]` and return the byte count consumed —
//! rather than owning any I/O.
//!
//! The synchronous DH helpers (`ee`/`es_*`/`se_*`/`ss`) live here; the
//! provider-free token crypto is delegated to the private `process`
//! module.
//!
//! # Two families
//!
//! The helpers that encrypt — `send_s`, `send_tail` and the split into a
//! transport — exist twice: the DH ones are bounded on
//! [`DhCurve`], the KEM ones (`*_kem`, plus `send_ekem`/`recv_ekem`/
//! `send_skem`/`recv_skem`) on [`KemCurve`] and [`KemProvider`]. A curve is
//! one or the other — `KemCurve` is sealed and no hiss KEM marker is a
//! `DhCurve` — so a KEM handshake cannot reach an encrypting helper that
//! skips the KEM checks below, and a DH handshake runs exactly the code it
//! always has.
//!
//! The KEM helpers enforce, at run time, the rules `noise!` checks for KEM
//! patterns at expansion (see [`docs/pqnoise.md`][pqnoise]):
//!
//! * **own freshness** — while the cipher is keyed, nothing is encrypted
//!   (an `s`, an `skem` ciphertext, a payload) and no transport is split
//!   off for a sending role until this party has mixed fresh material of
//!   its own; otherwise [`HandshakeError::FreshnessViolation`], before any
//!   randomness is drawn;
//! * **one decapsulation per ephemeral** — `recv_ekem` takes the ephemeral
//!   key out of the state and drops it after its single decapsulation;
//! * **provider faults are not forgeries** — any error a [`KemProvider`]
//!   returns becomes [`HandshakeError::Crypto`], the provider's error kept as
//!   the source, on both sides of the handshake. Whatever concerns the
//!   received bytes — a failed tag, which is also how a rejected ciphertext
//!   surfaces — is another variant.
//!
//! # An error is terminal
//!
//! These helpers mutate the symmetric state in place; the contract is the
//! same as in the private `process` module: a step that returns `Err`
//! leaves the handshake half-advanced and it **must be dropped**. The
//! macro-generated states enforce this by ownership — every token method
//! consumes `self`.
//!
//! [pqnoise]: https://github.com/primetype/hiss/blob/main/docs/pqnoise.md

use super::Protocol;
use super::buffers::{RecvBuffer, SendBuffer};
use super::cipher::Cipher;
use super::claimed::{Claimed, HandshakeId};
use super::error::HandshakeError;
use super::hash::Hash;
use super::pattern::Pattern;
use super::process;
use super::role::Role;
use super::transport::{PendingTransport, Transport, TransportRecv, TransportSend};
use crate::curve::{Curve, DhCurve, KemCurve};
use crate::provider::{CryptoKeyProvider, DhProvider, KemProvider};

#[doc(hidden)]
pub use super::handshake::HandshakeInner;

// ═══════════════════════════════════════════════════════════════
//  Construction and pre-messages
// ═══════════════════════════════════════════════════════════════

/// Build the runtime handshake state for `Proto`, mixing the prologue.
#[doc(hidden)]
pub fn new_handshake<Proto, CP>(
    provider: CP,
    prologue: &[u8],
) -> HandshakeInner<Proto::Curve, Proto::Cipher, Proto::Hash, CP>
where
    Proto: Protocol,
    CP: CryptoKeyProvider<Proto::Curve>,
{
    HandshakeInner::new::<Proto>(provider, prologue)
}

/// Pre-message: record the remote party's static public key.
#[doc(hidden)]
pub fn set_rs<Cu, Ci, H, CP>(
    inner: &mut HandshakeInner<Cu, Ci, H, CP>,
    remote_static: Cu::PublicKey,
) where
    Cu: Curve,
    Cu::PublicKey: AsRef<[u8]>,
    Ci: Cipher,
    H: Hash,
    CP: CryptoKeyProvider<Cu>,
{
    inner.symmetric.mix_hash(remote_static.as_ref());
    inner.rs = Some(remote_static);
    // A new peer static is unchallenged: any `skem` sent, and any
    // confirmation earned, was for the key this replaces.
    inner.skem_sent = false;
    inner.peer_confirmed = false;
}

/// Pre-message: record our local static key (deriving its public half).
#[doc(hidden)]
pub fn set_s<Cu, Ci, H, CP>(
    inner: &mut HandshakeInner<Cu, Ci, H, CP>,
    static_key: CP::PrivateKey,
) -> Result<(), HandshakeError>
where
    Cu: Curve,
    Cu::PublicKey: AsRef<[u8]>,
    Ci: Cipher,
    H: Hash,
    CP: CryptoKeyProvider<Cu>,
{
    let s_pub = inner
        .provider
        .public_key(&static_key)
        .map_err(|e| HandshakeError::Crypto(Box::new(e)))?;
    inner.symmetric.mix_hash(s_pub.as_ref());
    inner.s = Some(static_key);
    Ok(())
}

// ═══════════════════════════════════════════════════════════════
//  Mid-handshake observers
// ═══════════════════════════════════════════════════════════════

/// Our ephemeral public key, once an `e` token has generated it.
#[doc(hidden)]
pub fn local_ephemeral<Cu, Ci, H, CP>(
    inner: &HandshakeInner<Cu, Ci, H, CP>,
) -> Option<&Cu::PublicKey>
where
    Cu: Curve,
    Ci: Cipher,
    H: Hash,
    CP: CryptoKeyProvider<Cu>,
{
    inner.e_pub.as_ref()
}

/// The peer's ephemeral public key, once an `e` token has read it.
#[doc(hidden)]
pub fn remote_ephemeral<Cu, Ci, H, CP>(
    inner: &HandshakeInner<Cu, Ci, H, CP>,
) -> Option<&Cu::PublicKey>
where
    Cu: Curve,
    Ci: Cipher,
    H: Hash,
    CP: CryptoKeyProvider<Cu>,
{
    inner.re.as_ref()
}

/// The peer's static public key, once a pre-message or an `s` token has
/// established it.
#[doc(hidden)]
pub fn remote_static<Cu, Ci, H, CP>(inner: &HandshakeInner<Cu, Ci, H, CP>) -> Option<&Cu::PublicKey>
where
    Cu: Curve,
    Ci: Cipher,
    H: Hash,
    CP: CryptoKeyProvider<Cu>,
{
    inner.rs.as_ref()
}

// ═══════════════════════════════════════════════════════════════
//  Wire tokens — write into / read from caller-provided slices
// ═══════════════════════════════════════════════════════════════

/// `e` (send): generate our ephemeral, mix it, write its public key into
/// `out`. Returns the byte count written.
#[doc(hidden)]
pub fn send_e<Cu, Ci, H, CP>(
    inner: &mut HandshakeInner<Cu, Ci, H, CP>,
    out: &mut [u8],
) -> Result<usize, HandshakeError>
where
    Cu: DhCurve,
    Cu::PublicKey: AsRef<[u8]>,
    Ci: Cipher,
    H: Hash,
    CP: CryptoKeyProvider<Cu>,
{
    let e = inner
        .provider
        .generate_ephemeral_key()
        .map_err(|e| HandshakeError::Crypto(Box::new(e)))?;
    let e_pub = inner
        .provider
        .public_key(&e)
        .map_err(|e| HandshakeError::Crypto(Box::new(e)))?;
    let mut buffer = SendBuffer::new(out);
    buffer.write(e_pub.as_ref());
    inner.symmetric.mix_hash(e_pub.as_ref());
    if inner.has_psk {
        inner.symmetric.mix_key(e_pub.as_ref());
    }
    inner.e = Some(e);
    inner.e_pub = Some(e_pub);
    Ok(buffer.finish().len())
}

/// `s` (send): encrypt-and-hash our static public key into `out`.
/// Returns the byte count written.
#[doc(hidden)]
pub fn send_s<Cu, Ci, H, CP>(
    inner: &mut HandshakeInner<Cu, Ci, H, CP>,
    out: &mut [u8],
    static_key: CP::PrivateKey,
) -> Result<usize, HandshakeError>
where
    Cu: DhCurve,
    Cu::PublicKey: AsRef<[u8]>,
    Ci: Cipher,
    H: Hash,
    CP: CryptoKeyProvider<Cu>,
{
    let mut buffer = SendBuffer::new(out);
    process::send_s(inner, &mut buffer, static_key)?;
    Ok(buffer.finish().len())
}

/// `e` (recv): parse and mix the remote ephemeral from `input`.
/// Returns the revealed key and the byte count consumed.
#[doc(hidden)]
pub fn recv_e<Cu, Ci, H, CP>(
    inner: &mut HandshakeInner<Cu, Ci, H, CP>,
    input: &[u8],
) -> Result<(Cu::PublicKey, usize), HandshakeError>
where
    Cu: Curve,
    Cu::PublicKey: AsRef<[u8]>,
    Ci: Cipher,
    H: Hash,
    CP: CryptoKeyProvider<Cu>,
{
    let mut buffer = RecvBuffer::new(input);
    let re = process::recv_e(inner, &mut buffer)?;
    let consumed = input.len() - buffer.remaining().len();
    Ok((re, consumed))
}

/// `s` (recv): parse, decrypt, and mix the remote static from `input`.
/// Returns the revealed key and the byte count consumed.
#[doc(hidden)]
pub fn recv_s<Cu, Ci, H, CP>(
    inner: &mut HandshakeInner<Cu, Ci, H, CP>,
    input: &[u8],
) -> Result<(Cu::PublicKey, usize), HandshakeError>
where
    Cu: DhCurve,
    Cu::PublicKey: AsRef<[u8]>,
    Ci: Cipher,
    H: Hash,
    CP: CryptoKeyProvider<Cu>,
{
    let mut buffer = RecvBuffer::new(input);
    let rs = process::recv_s(inner, &mut buffer)?;
    let consumed = input.len() - buffer.remaining().len();
    Ok((rs, consumed))
}

// ═══════════════════════════════════════════════════════════════
//  DH tokens — synchronous provider calls, no wire bytes
// ═══════════════════════════════════════════════════════════════

/// Which of a party's keys a DH token takes: its ephemeral or its static.
#[derive(Clone, Copy)]
enum DhKey {
    Ephemeral,
    Static,
}

/// The body every DH token shares: take our `local` private key and the
/// peer's `remote` public key, run the provider's DH over them and mix the
/// result into the chaining key. A key the state does not hold yet is the
/// matching `Missing*` error, our own checked before the peer's; a provider
/// fault is [`HandshakeError::Crypto`].
fn mix_dh<Cu, Ci, H, CP>(
    inner: &mut HandshakeInner<Cu, Ci, H, CP>,
    local: DhKey,
    remote: DhKey,
) -> Result<(), HandshakeError>
where
    Cu: DhCurve,
    Cu::SharedSecret: AsRef<[u8]>,
    Ci: Cipher,
    H: Hash,
    CP: DhProvider<Cu>,
{
    let local = match local {
        DhKey::Ephemeral => inner
            .e
            .as_ref()
            .ok_or(HandshakeError::MissingEphemeralKey)?,
        DhKey::Static => inner.s.as_ref().ok_or(HandshakeError::MissingStaticKey)?,
    };
    let remote = match remote {
        DhKey::Ephemeral => inner
            .re
            .as_ref()
            .ok_or(HandshakeError::MissingRemoteEphemeral)?,
        DhKey::Static => inner
            .rs
            .as_ref()
            .ok_or(HandshakeError::MissingRemoteStatic)?,
    };
    let shared = inner
        .provider
        .dh(local, remote)
        .map_err(|e| HandshakeError::Crypto(Box::new(e)))?;
    inner.symmetric.mix_key(shared.as_ref());
    Ok(())
}

/// Initiator `es`: mix `DH(e, rs)`.
#[doc(hidden)]
pub fn es_initiator<Cu, Ci, H, CP>(
    inner: &mut HandshakeInner<Cu, Ci, H, CP>,
) -> Result<(), HandshakeError>
where
    Cu: DhCurve,
    Cu::SharedSecret: AsRef<[u8]>,
    Ci: Cipher,
    H: Hash,
    CP: DhProvider<Cu>,
{
    mix_dh(inner, DhKey::Ephemeral, DhKey::Static)
}

/// Responder `es`: mix `DH(s, re)`.
#[doc(hidden)]
pub fn es_responder<Cu, Ci, H, CP>(
    inner: &mut HandshakeInner<Cu, Ci, H, CP>,
) -> Result<(), HandshakeError>
where
    Cu: DhCurve,
    Cu::SharedSecret: AsRef<[u8]>,
    Ci: Cipher,
    H: Hash,
    CP: DhProvider<Cu>,
{
    mix_dh(inner, DhKey::Static, DhKey::Ephemeral)
}

/// `ee`: mix `DH(e, re)` (role-independent).
#[doc(hidden)]
pub fn ee<Cu, Ci, H, CP>(inner: &mut HandshakeInner<Cu, Ci, H, CP>) -> Result<(), HandshakeError>
where
    Cu: DhCurve,
    Cu::SharedSecret: AsRef<[u8]>,
    Ci: Cipher,
    H: Hash,
    CP: DhProvider<Cu>,
{
    mix_dh(inner, DhKey::Ephemeral, DhKey::Ephemeral)
}

/// Initiator `se`: mix `DH(s, re)`.
#[doc(hidden)]
pub fn se_initiator<Cu, Ci, H, CP>(
    inner: &mut HandshakeInner<Cu, Ci, H, CP>,
) -> Result<(), HandshakeError>
where
    Cu: DhCurve,
    Cu::SharedSecret: AsRef<[u8]>,
    Ci: Cipher,
    H: Hash,
    CP: DhProvider<Cu>,
{
    mix_dh(inner, DhKey::Static, DhKey::Ephemeral)
}

/// Responder `se`: mix `DH(e, rs)`.
#[doc(hidden)]
pub fn se_responder<Cu, Ci, H, CP>(
    inner: &mut HandshakeInner<Cu, Ci, H, CP>,
) -> Result<(), HandshakeError>
where
    Cu: DhCurve,
    Cu::SharedSecret: AsRef<[u8]>,
    Ci: Cipher,
    H: Hash,
    CP: DhProvider<Cu>,
{
    mix_dh(inner, DhKey::Ephemeral, DhKey::Static)
}

/// `ss`: mix `DH(s, rs)` (role-independent).
#[doc(hidden)]
pub fn ss<Cu, Ci, H, CP>(inner: &mut HandshakeInner<Cu, Ci, H, CP>) -> Result<(), HandshakeError>
where
    Cu: DhCurve,
    Cu::SharedSecret: AsRef<[u8]>,
    Ci: Cipher,
    H: Hash,
    CP: DhProvider<Cu>,
{
    mix_dh(inner, DhKey::Static, DhKey::Static)
}

/// `psk`: mix the pre-shared key (no wire bytes).
#[doc(hidden)]
pub fn psk<Cu, Ci, H, CP>(
    inner: &mut HandshakeInner<Cu, Ci, H, CP>,
    psk: &crate::psk::Psk,
) -> Result<(), HandshakeError>
where
    Cu: Curve,
    Ci: Cipher,
    H: Hash,
    CP: CryptoKeyProvider<Cu>,
{
    process::do_psk(inner, psk)
}

// ═══════════════════════════════════════════════════════════════
//  Message tails and finalisation
// ═══════════════════════════════════════════════════════════════

/// Close an outgoing message: encrypt-and-hash `payload` (the message's
/// declared application payload; empty for a payload-free message) into
/// `out` — its ciphertext plus a `TAG_SIZE` tag when keyed, the bare
/// payload bytes otherwise. Returns the byte count written.
#[doc(hidden)]
pub fn send_tail<Cu, Ci, H, CP>(
    inner: &mut HandshakeInner<Cu, Ci, H, CP>,
    out: &mut [u8],
    payload: &[u8],
) -> Result<usize, HandshakeError>
where
    Cu: DhCurve,
    Ci: Cipher,
    H: Hash,
    CP: CryptoKeyProvider<Cu>,
{
    let mut buffer = SendBuffer::new(out);
    process::send_payload(inner, &mut buffer, payload)?;
    Ok(buffer.finish().len())
}

/// Close an incoming message: decrypt the trailing payload into
/// `payload_out` (empty for a payload-free message, making the tail the
/// bare tag), consuming all of `input` and verifying the tag where one
/// exists. On a failed tag the cipher zeroes `payload_out` before the
/// error returns.
#[doc(hidden)]
pub fn recv_tail<Cu, Ci, H, CP>(
    inner: &mut HandshakeInner<Cu, Ci, H, CP>,
    input: &[u8],
    payload_out: &mut [u8],
) -> Result<(), HandshakeError>
where
    Cu: Curve,
    Ci: Cipher,
    H: Hash,
    CP: CryptoKeyProvider<Cu>,
{
    let mut buffer = RecvBuffer::new(input);
    process::recv_payload(inner, &mut buffer, payload_out)
}

/// The compile-time guard of the three DH splitters below and of the four
/// KEM splitters ([`into_transport_kem`] and the rest).
///
/// `#[track_caller]`, so a failed guard is reported at its call in this
/// file rather than inside the standard library's `panic!` expansion. A
/// diagnostic that quotes the standard library's source reads differently
/// on a toolchain without the `rust-src` component, and the compile-fail
/// snapshots under `tests/ui_dh/` and `tests/ui_pq/` must not depend on
/// that.
#[track_caller]
const fn one_way_guard(holds: bool, message: &'static str) {
    if !holds {
        panic!("{}", message)
    }
}

/// Split the completed handshake into the post-handshake [`Transport`].
/// Interactive patterns only — a compile-time error for a one-way pattern,
/// whose roles complete through [`into_send_only`] / [`into_recv_only`]
/// (Noise §7.4: the recipient must not send).
#[doc(hidden)]
pub fn into_transport<Proto, R, CP>(
    inner: HandshakeInner<Proto::Curve, Proto::Cipher, Proto::Hash, CP>,
) -> Transport<Proto>
where
    Proto: Protocol,
    Proto::Curve: DhCurve,
    R: Role,
    CP: CryptoKeyProvider<Proto::Curve>,
{
    const {
        one_way_guard(
            <Proto::Pattern as Pattern>::NUM_MESSAGES > 1,
            "a one-way pattern completes into into_send_only / into_recv_only (Noise §7.4)",
        )
    };
    process::recv_to_transport::<Proto, R, CP>(inner)
}

/// Split a completed **one-way** DH handshake into the sender's
/// [`TransportSend`]: its sending cipher, and no receive direction.
/// A compile-time error unless `Proto` is one-way and `R` is
/// [`Initiator`](crate::noise::Initiator), its sender. Like every
/// `#[doc(hidden)]` support function, it takes the role on trust: the
/// state does not record which side drove it.
#[doc(hidden)]
pub fn into_send_only<Proto, R, CP>(
    inner: HandshakeInner<Proto::Curve, Proto::Cipher, Proto::Hash, CP>,
) -> TransportSend<Proto>
where
    Proto: Protocol,
    Proto::Curve: DhCurve,
    R: Role,
    CP: CryptoKeyProvider<Proto::Curve>,
{
    const {
        one_way_guard(
            <Proto::Pattern as Pattern>::NUM_MESSAGES == 1 && R::IS_INITIATOR,
            "into_send_only is for a one-way pattern's sender, its initiator (Noise §7.4)",
        )
    };
    process::to_send_only::<Proto, R, CP>(inner)
}

/// Split a completed **one-way** DH handshake into the recipient's
/// [`TransportRecv`]: its receiving cipher, and no send direction — a
/// one-way recipient must not send (Noise §7.4). A compile-time error
/// unless `Proto` is one-way and `R` is
/// [`Responder`](crate::noise::Responder), its recipient.
#[doc(hidden)]
pub fn into_recv_only<Proto, R, CP>(
    inner: HandshakeInner<Proto::Curve, Proto::Cipher, Proto::Hash, CP>,
) -> TransportRecv<Proto>
where
    Proto: Protocol,
    Proto::Curve: DhCurve,
    R: Role,
    CP: CryptoKeyProvider<Proto::Curve>,
{
    const {
        one_way_guard(
            <Proto::Pattern as Pattern>::NUM_MESSAGES == 1 && !R::IS_INITIATOR,
            "into_recv_only is for a one-way pattern's recipient, its responder (Noise §7.4)",
        )
    };
    process::to_recv_only::<Proto, R, CP>(inner)
}

// ═══════════════════════════════════════════════════════════════
//  KEM (PQNoise) handshakes
// ═══════════════════════════════════════════════════════════════

/// Build the runtime handshake state for a KEM `Proto`, mixing the
/// prologue, with a fresh handshake id for its [`Claimed`] values.
#[doc(hidden)]
pub fn new_handshake_kem<Proto, CP>(
    provider: CP,
    prologue: &[u8],
) -> HandshakeInner<Proto::Curve, Proto::Cipher, Proto::Hash, CP>
where
    Proto: Protocol,
    Proto::Curve: KemCurve,
    CP: KemProvider<Proto::Curve>,
{
    let mut inner = HandshakeInner::new::<Proto>(provider, prologue);
    inner.handshake = HandshakeId::fresh();
    inner
}

/// Wrap `value` as a claim made during this handshake.
#[doc(hidden)]
pub fn claim<Cu, Ci, H, CP, T>(inner: &HandshakeInner<Cu, Ci, H, CP>, value: T) -> Claimed<T>
where
    Cu: KemCurve,
    Ci: Cipher,
    H: Hash,
    CP: CryptoKeyProvider<Cu>,
{
    Claimed::new(value, inner.handshake)
}

/// The peer's static public key as a claim, once a pre-message or an `s`
/// token has named it.
#[doc(hidden)]
pub fn claimed_remote_static<Cu, Ci, H, CP>(
    inner: &HandshakeInner<Cu, Ci, H, CP>,
) -> Option<Claimed<&Cu::PublicKey>>
where
    Cu: KemCurve,
    Ci: Cipher,
    H: Hash,
    CP: CryptoKeyProvider<Cu>,
{
    inner
        .rs
        .as_ref()
        .map(|rs| Claimed::new(rs, inner.handshake))
}

/// The own-freshness guard: refuse to encrypt under a keyed cipher until
/// this party has mixed fresh material of its own. An unkeyed write is not
/// encryption (it travels in the clear) and passes.
fn check_own_fresh<Cu, Ci, H, CP>(
    inner: &HandshakeInner<Cu, Ci, H, CP>,
) -> Result<(), HandshakeError>
where
    Cu: KemCurve,
    Ci: Cipher,
    H: Hash,
    CP: CryptoKeyProvider<Cu>,
{
    if inner.symmetric.has_key() && !inner.own_fresh {
        Err(HandshakeError::FreshnessViolation)
    } else {
        Ok(())
    }
}

/// The error a failed provider call returns — encapsulation while writing,
/// decapsulation while reading: [`HandshakeError::Crypto`], keeping the
/// provider's own error as the source, as for DH and key generation.
fn provider_failed<T, E>(result: Result<T, E>) -> HandshakeError
where
    E: std::error::Error + Send + Sync + 'static,
{
    match result {
        Err(e) => HandshakeError::Crypto(Box::new(e)),
        // Only called on an `Err`.
        Ok(_) => HandshakeError::Crypto("KEM provider failed".into()),
    }
}

/// `e` (send) in a KEM handshake: generate our ephemeral KEM key pair (for
/// [`EphemeralOnly`](crate::provider::EphemeralOnly): draws `d` then `z`),
/// write its public (encapsulation) key in the clear and `MixHash` it; in a
/// PSK pattern also `MixKey` it, which counts as own fresh material.
#[doc(hidden)]
pub fn send_e_kem<Cu, Ci, H, CP>(
    inner: &mut HandshakeInner<Cu, Ci, H, CP>,
    out: &mut [u8],
) -> Result<usize, HandshakeError>
where
    Cu: KemCurve,
    Cu::PublicKey: AsRef<[u8]>,
    Ci: Cipher,
    H: Hash,
    CP: KemProvider<Cu>,
{
    let e = inner
        .provider
        .generate_ephemeral_key()
        .map_err(|e| HandshakeError::Crypto(Box::new(e)))?;
    let e_pub = inner
        .provider
        .public_key(&e)
        .map_err(|e| HandshakeError::Crypto(Box::new(e)))?;
    let mut buffer = SendBuffer::new(out);
    buffer.write(e_pub.as_ref());
    inner.symmetric.mix_hash(e_pub.as_ref());
    if inner.has_psk {
        inner.symmetric.mix_key(e_pub.as_ref());
        inner.own_fresh = true;
    }
    inner.e = Some(e);
    inner.e_pub = Some(e_pub);
    Ok(buffer.finish().len())
}

/// `e` (recv) in a KEM handshake: parse the peer's ephemeral public key —
/// exact length and the curve's validation (for ML-KEM, the FIPS 203 §7.2
/// modulus check) — `MixHash` it, and `MixKey` it in a PSK pattern. Never
/// own fresh material. Returns the key and the byte count consumed.
#[doc(hidden)]
pub fn recv_e_kem<Cu, Ci, H, CP>(
    inner: &mut HandshakeInner<Cu, Ci, H, CP>,
    input: &[u8],
) -> Result<(Cu::PublicKey, usize), HandshakeError>
where
    Cu: KemCurve,
    Cu::PublicKey: AsRef<[u8]>,
    Ci: Cipher,
    H: Hash,
    CP: KemProvider<Cu>,
{
    let mut buffer = RecvBuffer::new(input);
    let re = process::recv_e(inner, &mut buffer)?;
    let consumed = input.len() - buffer.remaining().len();
    Ok((re, consumed))
}

/// `s` (send) in a KEM handshake: `EncryptAndHash` our static public key —
/// refused with [`HandshakeError::FreshnessViolation`] while the cipher is
/// keyed and we hold no fresh material of our own.
#[doc(hidden)]
pub fn send_s_kem<Cu, Ci, H, CP>(
    inner: &mut HandshakeInner<Cu, Ci, H, CP>,
    out: &mut [u8],
    static_key: CP::PrivateKey,
) -> Result<usize, HandshakeError>
where
    Cu: KemCurve,
    Cu::PublicKey: AsRef<[u8]>,
    Ci: Cipher,
    H: Hash,
    CP: KemProvider<Cu>,
{
    check_own_fresh(inner)?;
    let mut buffer = SendBuffer::new(out);
    process::send_s(inner, &mut buffer, static_key)?;
    Ok(buffer.finish().len())
}

/// `s` (recv) in a KEM handshake: `DecryptAndHash` the peer's static public
/// key into a heap buffer sized for the curve's key (a KEM key does not fit
/// the DH path's fixed stack scratch), then parse it with the curve's
/// validation (for ML-KEM, length and the FIPS 203 §7.2 modulus check).
/// Returns the key and the byte count consumed.
#[doc(hidden)]
pub fn recv_s_kem<Cu, Ci, H, CP>(
    inner: &mut HandshakeInner<Cu, Ci, H, CP>,
    input: &[u8],
) -> Result<(Cu::PublicKey, usize), HandshakeError>
where
    Cu: KemCurve,
    Cu::PublicKey: AsRef<[u8]>,
    Ci: Cipher,
    H: Hash,
    CP: KemProvider<Cu>,
{
    let wire_len = if inner.symmetric.has_key() {
        Cu::PUBLIC_KEY_SIZE + Ci::TAG_SIZE
    } else {
        Cu::PUBLIC_KEY_SIZE
    };
    let mut buffer = RecvBuffer::new(input);
    let ciphertext = buffer.read(wire_len)?;
    let mut key = vec![0u8; Cu::PUBLIC_KEY_SIZE];
    let len = inner.symmetric.decrypt_and_hash(ciphertext, &mut key)?;
    let rs = Cu::public_key_from_bytes(&key[..len])
        .map_err(|e| HandshakeError::InvalidPublicKey(Box::new(e)))?;
    inner.rs = Some(rs.clone());
    // As in `set_rs`: a confirmation is tied to the key it challenged.
    inner.skem_sent = false;
    inner.peer_confirmed = false;
    Ok((rs, wire_len))
}

/// `ekem` (send): encapsulate to the peer's ephemeral (for
/// [`EphemeralOnly`](crate::provider::EphemeralOnly): draws `m`), write the
/// ciphertext in the clear, `MixHash` it, then `MixKey` the shared secret —
/// own fresh material. Returns the byte count written.
#[doc(hidden)]
pub fn send_ekem<Cu, Ci, H, CP>(
    inner: &mut HandshakeInner<Cu, Ci, H, CP>,
    out: &mut [u8],
) -> Result<usize, HandshakeError>
where
    Cu: KemCurve,
    Ci: Cipher,
    H: Hash,
    CP: KemProvider<Cu>,
{
    let re = inner
        .re
        .as_ref()
        .ok_or(HandshakeError::MissingRemoteEphemeral)?;
    // Bound by reference and dropped in place: the shared secret is never
    // moved out of the provider's result, so no copy of it outlives this
    // function unwiped (`SharedSecret` wipes itself on drop).
    let encapsulated = inner.provider.encapsulate(re);
    let (ciphertext, secret) = match &encapsulated {
        Ok((ciphertext, secret)) => (ciphertext, secret),
        Err(_) => return Err(provider_failed(encapsulated)),
    };
    let mut buffer = SendBuffer::new(out);
    buffer.write(ciphertext.as_ref());
    inner.symmetric.mix_hash(ciphertext.as_ref());
    inner.symmetric.mix_key(secret.as_ref());
    inner.own_fresh = true;
    Ok(buffer.finish().len())
}

/// `ekem` (recv): read the ciphertext (length only), `MixHash` it,
/// decapsulate it with our ephemeral — which is taken out of the state and
/// destroyed, so it decapsulates exactly once — then `MixKey` the shared
/// secret: own fresh material, because the ephemeral is ours. A provider
/// error is [`HandshakeError::Crypto`], its source kept. Returns the byte
/// count consumed.
#[doc(hidden)]
pub fn recv_ekem<Cu, Ci, H, CP>(
    inner: &mut HandshakeInner<Cu, Ci, H, CP>,
    input: &[u8],
) -> Result<usize, HandshakeError>
where
    Cu: KemCurve,
    Ci: Cipher,
    H: Hash,
    CP: KemProvider<Cu>,
{
    let mut buffer = RecvBuffer::new(input);
    let bytes = buffer.read(Cu::CIPHERTEXT_SIZE)?;
    let ciphertext =
        Cu::ciphertext_from_bytes(bytes).map_err(|_| HandshakeError::DecryptionFailed)?;
    inner.symmetric.mix_hash(bytes);
    // Single use (SP 800-227 §4.2): the ephemeral leaves the state here and
    // is dropped — and wiped — once its one decapsulation returns.
    let e = inner.e.take().ok_or(HandshakeError::MissingEphemeralKey)?;
    let decapsulated = inner.provider.decapsulate(&e, &ciphertext);
    drop(e);
    let secret = match &decapsulated {
        Ok(secret) => secret,
        Err(_) => return Err(provider_failed(decapsulated)),
    };
    inner.symmetric.mix_key(secret.as_ref());
    inner.own_fresh = true;
    Ok(Cu::CIPHERTEXT_SIZE)
}

/// `skem` (send): encapsulate to the peer's static (for
/// [`EphemeralOnly`](crate::provider::EphemeralOnly): draws `m`),
/// `EncryptAndHash` the ciphertext (in the clear while unkeyed), then
/// `MixKeyAndHash` the shared secret — own fresh material, from then on.
/// Refused with [`HandshakeError::FreshnessViolation`], before anything is
/// drawn, while the cipher is keyed and we hold no fresh material yet: the
/// ciphertext is encrypted before its own secret is mixed. Returns the byte
/// count written.
#[doc(hidden)]
pub fn send_skem<Cu, Ci, H, CP>(
    inner: &mut HandshakeInner<Cu, Ci, H, CP>,
    out: &mut [u8],
) -> Result<usize, HandshakeError>
where
    Cu: KemCurve,
    Ci: Cipher,
    H: Hash,
    CP: KemProvider<Cu>,
{
    check_own_fresh(inner)?;
    let rs = inner
        .rs
        .as_ref()
        .ok_or(HandshakeError::MissingRemoteStatic)?;
    // See `send_ekem`: the result is bound by reference and dropped in place.
    let encapsulated = inner.provider.encapsulate(rs);
    let (ciphertext, secret) = match &encapsulated {
        Ok((ciphertext, secret)) => (ciphertext, secret),
        Err(_) => return Err(provider_failed(encapsulated)),
    };
    let out_len = if inner.symmetric.has_key() {
        Cu::CIPHERTEXT_SIZE + Ci::TAG_SIZE
    } else {
        Cu::CIPHERTEXT_SIZE
    };
    let mut buffer = SendBuffer::new(out);
    let slot = buffer.reserve(out_len);
    inner
        .symmetric
        .encrypt_and_hash(ciphertext.as_ref(), slot)?;
    inner.symmetric.mix_key_and_hash(secret.as_ref());
    inner.own_fresh = true;
    inner.skem_sent = true;
    Ok(buffer.finish().len())
}

/// `skem` (recv): `DecryptAndHash` the ciphertext (read in the clear, plus
/// `MixHash`, while unkeyed), decapsulate it with our **static** key, then
/// `MixKeyAndHash` the shared secret. Not own fresh material: the peer chose
/// it, and a replayed message repeats it. A provider error is
/// [`HandshakeError::Crypto`], its source kept. Returns the byte count
/// consumed.
#[doc(hidden)]
pub fn recv_skem<Cu, Ci, H, CP>(
    inner: &mut HandshakeInner<Cu, Ci, H, CP>,
    input: &[u8],
) -> Result<usize, HandshakeError>
where
    Cu: KemCurve,
    Ci: Cipher,
    H: Hash,
    CP: KemProvider<Cu>,
{
    let wire_len = if inner.symmetric.has_key() {
        Cu::CIPHERTEXT_SIZE + Ci::TAG_SIZE
    } else {
        Cu::CIPHERTEXT_SIZE
    };
    let mut buffer = RecvBuffer::new(input);
    let wire = buffer.read(wire_len)?;
    let mut bytes = vec![0u8; Cu::CIPHERTEXT_SIZE];
    let len = inner.symmetric.decrypt_and_hash(wire, &mut bytes)?;
    let ciphertext =
        Cu::ciphertext_from_bytes(&bytes[..len]).map_err(|_| HandshakeError::DecryptionFailed)?;
    let s = inner.s.as_ref().ok_or(HandshakeError::MissingStaticKey)?;
    let decapsulated = inner.provider.decapsulate(s, &ciphertext);
    let secret = match &decapsulated {
        Ok(secret) => secret,
        Err(_) => return Err(provider_failed(decapsulated)),
    };
    inner.symmetric.mix_key_and_hash(secret.as_ref());
    Ok(wire_len)
}

/// Close an outgoing KEM-handshake message: `EncryptAndHash` the payload —
/// refused with [`HandshakeError::FreshnessViolation`] while the cipher is
/// keyed and we hold no fresh material of our own. Returns the byte count
/// written.
#[doc(hidden)]
pub fn send_tail_kem<Cu, Ci, H, CP>(
    inner: &mut HandshakeInner<Cu, Ci, H, CP>,
    out: &mut [u8],
    payload: &[u8],
) -> Result<usize, HandshakeError>
where
    Cu: KemCurve,
    Ci: Cipher,
    H: Hash,
    CP: KemProvider<Cu>,
{
    check_own_fresh(inner)?;
    let mut buffer = SendBuffer::new(out);
    process::send_payload(inner, &mut buffer, payload)?;
    Ok(buffer.finish().len())
}

/// Close an incoming KEM-handshake message: decrypt the trailing payload
/// into `payload_out` and verify its tag, as [`recv_tail`] does. A message
/// that verifies after this party's `skem` to the peer's static key
/// **confirms** that key: its key depends on a secret only the static's
/// holder can decapsulate. The confirmation belongs to the key the `skem`
/// went to: [`set_rs`] and [`recv_s_kem`] clear it, with the `skem`.
#[doc(hidden)]
pub fn recv_tail_kem<Cu, Ci, H, CP>(
    inner: &mut HandshakeInner<Cu, Ci, H, CP>,
    input: &[u8],
    payload_out: &mut [u8],
) -> Result<(), HandshakeError>
where
    Cu: KemCurve,
    Ci: Cipher,
    H: Hash,
    CP: KemProvider<Cu>,
{
    let mut buffer = RecvBuffer::new(input);
    process::recv_payload(inner, &mut buffer, payload_out)?;
    if inner.skem_sent {
        inner.peer_confirmed = true;
    }
    Ok(())
}

/// Split a completed KEM handshake whose role ends with its peer's static
/// confirmed (or with no peer static) into a [`Transport`]. Interactive
/// patterns only — a compile-time error for a one-way pattern, whose roles
/// complete through [`into_send_only_kem`] / [`into_recv_only_kem`] (Noise
/// §7.4: the recipient must not send). Refused with
/// [`HandshakeError::FreshnessViolation`] if this party never mixed fresh
/// material of its own: its send cipher would be the peer's choice alone.
/// Refused with [`HandshakeError::UnconfirmedPeer`] if there is a peer
/// static and the peer has not confirmed it (see [`recv_tail_kem`]): a
/// `Transport` can [`vouch`](Transport::vouch) for this handshake's
/// [`Claimed`] values, so it is minted only once they are facts — an
/// unconfirmed role completes through [`into_pending_kem`] instead.
#[doc(hidden)]
pub fn into_transport_kem<Proto, R, CP>(
    inner: HandshakeInner<Proto::Curve, Proto::Cipher, Proto::Hash, CP>,
) -> Result<Transport<Proto>, HandshakeError>
where
    Proto: Protocol,
    Proto::Curve: KemCurve,
    R: Role,
    CP: KemProvider<Proto::Curve>,
{
    const {
        one_way_guard(
            <Proto::Pattern as Pattern>::NUM_MESSAGES > 1,
            "a one-way pattern completes into into_send_only_kem / into_recv_only_kem (Noise §7.4)",
        )
    };
    if !inner.own_fresh {
        return Err(HandshakeError::FreshnessViolation);
    }
    if inner.rs.is_some() && !inner.peer_confirmed {
        return Err(HandshakeError::UnconfirmedPeer);
    }
    Ok(process::recv_to_transport::<Proto, R, CP>(inner))
}

/// Split a completed KEM handshake whose role ends with its peer's static
/// still **unconfirmed** into a [`PendingTransport`]. Interactive patterns
/// only, like [`into_transport_kem`]: a compile-time error for a one-way
/// pattern. Refused like [`into_transport_kem`];
/// [`HandshakeError::MissingRemoteStatic`] if there
/// is no peer static to confirm; [`HandshakeError::UnconfirmedPeer`] if
/// this party never sent an `skem` to that static — the peer's first
/// transport record would then prove nothing about it, so
/// [`PendingTransport::confirm`] must not accept it as proof.
#[doc(hidden)]
pub fn into_pending_kem<Proto, R, CP>(
    inner: HandshakeInner<Proto::Curve, Proto::Cipher, Proto::Hash, CP>,
) -> Result<PendingTransport<Proto>, HandshakeError>
where
    Proto: Protocol,
    Proto::Curve: KemCurve,
    R: Role,
    CP: KemProvider<Proto::Curve>,
{
    const {
        one_way_guard(
            <Proto::Pattern as Pattern>::NUM_MESSAGES > 1,
            "a one-way pattern completes into into_send_only_kem / into_recv_only_kem (Noise §7.4)",
        )
    };
    if !inner.own_fresh {
        return Err(HandshakeError::FreshnessViolation);
    }
    if inner.rs.is_none() {
        return Err(HandshakeError::MissingRemoteStatic);
    }
    if !inner.skem_sent {
        return Err(HandshakeError::UnconfirmedPeer);
    }
    Ok(PendingTransport::new(process::recv_to_transport::<
        Proto,
        R,
        CP,
    >(inner)))
}

/// Split a completed one-way KEM handshake into the sender's
/// [`TransportSend`]. A compile-time error unless `Proto` is one-way and
/// `R` is [`Initiator`](crate::noise::Initiator), its sender; like
/// [`into_send_only`], it takes the role on trust. Refused with
/// [`HandshakeError::FreshnessViolation`] like [`into_transport_kem`].
#[doc(hidden)]
pub fn into_send_only_kem<Proto, R, CP>(
    inner: HandshakeInner<Proto::Curve, Proto::Cipher, Proto::Hash, CP>,
) -> Result<TransportSend<Proto>, HandshakeError>
where
    Proto: Protocol,
    Proto::Curve: KemCurve,
    R: Role,
    CP: KemProvider<Proto::Curve>,
{
    const {
        one_way_guard(
            <Proto::Pattern as Pattern>::NUM_MESSAGES == 1 && R::IS_INITIATOR,
            "into_send_only_kem is for a one-way pattern's sender, its initiator (Noise §7.4)",
        )
    };
    if !inner.own_fresh {
        return Err(HandshakeError::FreshnessViolation);
    }
    Ok(process::to_send_only::<Proto, R, CP>(inner))
}

/// Split a completed one-way KEM handshake into the recipient's
/// [`TransportRecv`]: it holds no send cipher, so it never encrypts and
/// needs no fresh material of its own. A compile-time error unless `Proto`
/// is one-way and `R` is [`Responder`](crate::noise::Responder), its
/// recipient.
#[doc(hidden)]
pub fn into_recv_only_kem<Proto, R, CP>(
    inner: HandshakeInner<Proto::Curve, Proto::Cipher, Proto::Hash, CP>,
) -> TransportRecv<Proto>
where
    Proto: Protocol,
    Proto::Curve: KemCurve,
    R: Role,
    CP: KemProvider<Proto::Curve>,
{
    const {
        one_way_guard(
            <Proto::Pattern as Pattern>::NUM_MESSAGES == 1 && !R::IS_INITIATOR,
            "into_recv_only_kem is for a one-way pattern's recipient, its responder (Noise §7.4)",
        )
    };
    process::to_recv_only::<Proto, R, CP>(inner)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::noise::{Blake2b, ChaChaPoly, Noise, X25519, pattern};
    use crate::provider::EphemeralOnly;
    use core::mem::discriminant;
    use rand::SeedableRng;
    use rand::rngs::StdRng;

    type Proto = Noise<pattern::KK, X25519, ChaChaPoly, Blake2b>;
    type Inner = HandshakeInner<X25519, ChaChaPoly, Blake2b, EphemeralOnly<StdRng>>;
    type Token = fn(&mut Inner) -> Result<(), HandshakeError>;

    /// A state holding both of our keys (`e`, `s`) when `ours`, and both of
    /// the peer's (`re`, `rs`) when `theirs`.
    fn state(ours: bool, theirs: bool) -> Inner {
        let mut inner =
            new_handshake::<Proto, _>(EphemeralOnly::new(StdRng::seed_from_u64(7)), b"");
        let key = |inner: &mut Inner| {
            CryptoKeyProvider::<X25519>::generate_ephemeral_key(&mut inner.provider).unwrap()
        };
        if ours {
            inner.e = Some(key(&mut inner));
            inner.s = Some(key(&mut inner));
        }
        if theirs {
            let (re, rs) = (key(&mut inner), key(&mut inner));
            inner.re = Some(CryptoKeyProvider::<X25519>::public_key(&inner.provider, &re).unwrap());
            inner.rs = Some(CryptoKeyProvider::<X25519>::public_key(&inner.provider, &rs).unwrap());
        }
        inner
    }

    /// Each DH token reaches for the two keys its name says: lacking one,
    /// it names that key, our own checked before the peer's; holding both,
    /// it mixes. The six share one body, so what tells them apart is only
    /// the pair each passes it.
    #[test]
    fn dh_tokens_name_the_key_they_lack() {
        use HandshakeError::{
            MissingEphemeralKey as E, MissingRemoteEphemeral as RE, MissingRemoteStatic as RS,
            MissingStaticKey as S,
        };
        let tokens: [(&str, Token, HandshakeError, HandshakeError); 6] = [
            ("es_initiator", es_initiator, E, RS),
            ("es_responder", es_responder, S, RE),
            ("ee", ee, E, RE),
            ("se_initiator", se_initiator, S, RE),
            ("se_responder", se_responder, E, RS),
            ("ss", ss, S, RS),
        ];
        for (name, token, ours, theirs) in tokens {
            for (have_ours, have_theirs) in [(false, false), (false, true), (true, false)] {
                let want = if have_ours { &theirs } else { &ours };
                let got = token(&mut state(have_ours, have_theirs)).unwrap_err();
                assert_eq!(
                    discriminant(&got),
                    discriminant(want),
                    "{name} with ours={have_ours}, theirs={have_theirs}: got {got:?}, want {want:?}"
                );
            }
            token(&mut state(true, true)).unwrap_or_else(|e| panic!("{name}: {e:?}"));
        }
    }
}
