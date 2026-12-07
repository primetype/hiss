//! Shared per-token crypto for the handshake.
//!
//! These free functions perform the Noise per-token cryptography on the
//! runtime [`HandshakeInner`] state. Every caller reaches them through
//! [`support`](super::support) — the state machines
//! [`noise!`](crate::noise!) generates and the internal Apple seal helpers
//! alike — which also holds the steps that generate an ephemeral or run a
//! DH, so each token has one implementation.
//!
//! Each function reads/writes the borrowed [`SendBuffer`]/[`RecvBuffer`]
//! scratch its caller hands it, and threads the symmetric state forward.
//! Role-dependent DH tokens (`Es`, `Se`) have separate
//! initiator/responder functions.
//!
//! # An error is terminal
//!
//! Every function here mutates the
//! [`SymmetricState`](super::symmetric_state::SymmetricState) in place as
//! it processes a token. If a step returns `Err`, that
//! mutation may be only partly applied: the handshake is left in a
//! half-advanced, internally inconsistent state. Such a state **must be
//! dropped** — it must never be reused or the failed step retried.
//! Continuing would silently diverge the transcript from the peer and
//! could undermine the security of the session. This invariant is not
//! re-checked at runtime; it is enforced only by ownership (every token
//! method consumes the handshake, so a failed step drops it).

use super::Protocol;
use super::buffers::{RecvBuffer, SendBuffer};
use super::cipher::Cipher;
use super::error::HandshakeError;
use super::handshake::HandshakeInner;
use super::hash::Hash;
use super::role::Role;
use super::transport::{Transport, TransportRecv, TransportSend};
use crate::curve::Curve;
use crate::provider::CryptoKeyProvider;

// ═══════════════════════════════════════════════════════════════
//  Payload helpers — EncryptAndHash(payload) / DecryptAndHash(payload)
// ═══════════════════════════════════════════════════════════════
//
// The Noise spec requires calling EncryptAndHash(payload) after
// processing all tokens in each handshake message. A message with no
// declared payload passes the empty one, whose tail is a
// bare TAG_SIZE-byte authentication tag once the cipher is keyed; the
// macro-generated states thread a message's declared `[N]` application
// payload through the same call, so exactly one encrypt-and-hash closes
// every message either way.

/// Encrypt `payload` (empty for a payload-free message) at the end of a
/// send message.
///
/// When keyed, reserves `payload.len() + TAG_SIZE` bytes in the buffer
/// for the ciphertext and its authentication tag. When unkeyed, the
/// payload travels in the clear (correct Noise behaviour for a
/// pre-keyed tail — confidentiality is positional and the caller's
/// concern); with an empty payload this is effectively a no-op
/// (mix_hash of empty).
pub(crate) fn send_payload<Cu, Ci, H, CP>(
    inner: &mut HandshakeInner<Cu, Ci, H, CP>,
    buffer: &mut SendBuffer<'_>,
    payload: &[u8],
) -> Result<(), HandshakeError>
where
    Cu: Curve,
    Ci: Cipher,
    H: Hash,
    CP: CryptoKeyProvider<Cu>,
{
    let tag_len = if inner.symmetric.has_key() {
        Ci::TAG_SIZE
    } else {
        0
    };
    let output = buffer.reserve(payload.len() + tag_len);
    inner.symmetric.encrypt_and_hash(payload, output)?;
    Ok(())
}

/// Decrypt the payload at the end of a receive message into
/// `payload_out` (empty for a payload-free message).
///
/// Consumes every remaining byte in the buffer — `payload_out.len()`
/// payload bytes plus the TAG_SIZE tag when keyed, the bare payload
/// bytes when unkeyed — verifying the authentication tag where one
/// exists. On a failed tag the cipher zeroes `payload_out` before the
/// error returns, so no unauthenticated plaintext escapes.
pub(crate) fn recv_payload<Cu, Ci, H, CP>(
    inner: &mut HandshakeInner<Cu, Ci, H, CP>,
    buffer: &mut RecvBuffer<'_>,
    payload_out: &mut [u8],
) -> Result<(), HandshakeError>
where
    Cu: Curve,
    Ci: Cipher,
    H: Hash,
    CP: CryptoKeyProvider<Cu>,
{
    let remaining_len = buffer.remaining().len();
    let ciphertext = buffer.read(remaining_len)?;
    inner.symmetric.decrypt_and_hash(ciphertext, payload_out)?;
    Ok(())
}

// ═══════════════════════════════════════════════════════════════
//  Finalization
// ═══════════════════════════════════════════════════════════════

/// Split the symmetric state into the post-handshake [`Transport`].
///
/// Called through [`support`](super::support) once the final token of the
/// last message has been processed.
pub(crate) fn recv_to_transport<Proto, R, CP>(
    inner: HandshakeInner<Proto::Curve, Proto::Cipher, Proto::Hash, CP>,
) -> Transport<Proto>
where
    Proto: Protocol,
    R: Role,
    CP: CryptoKeyProvider<Proto::Curve>,
{
    let session_id = inner.symmetric.handshake_hash().to_vec().into();
    let local_e = inner.e_pub;
    let remote_e = inner.re;
    let remote_s = inner.rs;
    let handshake = inner.handshake;
    let (c1, c2) = inner.symmetric.split();
    if R::IS_INITIATOR {
        Transport::new(c1, c2, session_id, local_e, remote_e, remote_s, handshake)
    } else {
        Transport::new(c2, c1, session_id, local_e, remote_e, remote_s, handshake)
    }
}

/// Split a completed **one-way** handshake into the sender's send-only
/// transport: role `R`'s sending cipher, and no receive direction.
pub(crate) fn to_send_only<Proto, R, CP>(
    inner: HandshakeInner<Proto::Curve, Proto::Cipher, Proto::Hash, CP>,
) -> TransportSend<Proto>
where
    Proto: Protocol,
    R: Role,
    CP: CryptoKeyProvider<Proto::Curve>,
{
    let session_id = inner.symmetric.handshake_hash().to_vec().into();
    let local_e = inner.e_pub;
    let remote_s = inner.rs;
    let (c1, c2) = inner.symmetric.split();
    let send = if R::IS_INITIATOR { c1 } else { c2 };
    TransportSend::one_way(send, session_id, local_e, remote_s)
}

/// Split a completed **one-way** handshake into the recipient's
/// receive-only transport: role `R`'s receiving cipher, and no send
/// direction — a one-way recipient must never send (Noise §7.4).
pub(crate) fn to_recv_only<Proto, R, CP>(
    inner: HandshakeInner<Proto::Curve, Proto::Cipher, Proto::Hash, CP>,
) -> TransportRecv<Proto>
where
    Proto: Protocol,
    R: Role,
    CP: CryptoKeyProvider<Proto::Curve>,
{
    let session_id = inner.symmetric.handshake_hash().to_vec().into();
    let remote_e = inner.re;
    let remote_s = inner.rs;
    let (c1, c2) = inner.symmetric.split();
    let recv = if R::IS_INITIATOR { c2 } else { c1 };
    TransportRecv::one_way(recv, session_id, remote_e, remote_s)
}

// ═══════════════════════════════════════════════════════════════
//  Shared token logic
// ═══════════════════════════════════════════════════════════════

pub(crate) fn recv_e<Cu, Ci, H, CP>(
    inner: &mut HandshakeInner<Cu, Ci, H, CP>,
    buffer: &mut RecvBuffer<'_>,
) -> Result<Cu::PublicKey, HandshakeError>
where
    Cu: Curve,
    Cu::PublicKey: AsRef<[u8]>,
    Ci: Cipher,
    H: Hash,
    CP: CryptoKeyProvider<Cu>,
{
    let bytes = buffer.read(Cu::PUBLIC_KEY_SIZE)?;
    let re = Cu::public_key_from_bytes(bytes)
        .map_err(|e| HandshakeError::InvalidPublicKey(Box::new(e)))?;
    // Reject any non-canonical on-wire encoding: a conformant peer sends
    // exactly the canonical form, so the re-serialized key must equal the
    // wire bytes. For curves with a single encoding this always holds; for
    // P-256 it rejects compressed / trailing-garbage encodings. Also makes
    // the receive transcript symmetric with the send path (which mixes the
    // canonical bytes).
    if re.as_ref() != bytes {
        return Err(HandshakeError::NonCanonicalPublicKey);
    }
    inner.symmetric.mix_hash(re.as_ref());
    if inner.has_psk {
        inner.symmetric.mix_key(re.as_ref());
    }
    let revealed = re.clone();
    inner.re = Some(re);
    Ok(revealed)
}

pub(crate) fn send_s<Cu, Ci, H, CP>(
    inner: &mut HandshakeInner<Cu, Ci, H, CP>,
    buffer: &mut SendBuffer<'_>,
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
    let out_len = if inner.symmetric.has_key() {
        Cu::PUBLIC_KEY_SIZE + Ci::TAG_SIZE
    } else {
        Cu::PUBLIC_KEY_SIZE
    };
    let output = buffer.reserve(out_len);
    inner.symmetric.encrypt_and_hash(s_pub.as_ref(), output)?;
    inner.s = Some(static_key);
    Ok(())
}

/// Stack scratch for a decrypted remote static key in [`recv_s`].
///
/// A fixed size because `[u8; Cu::PUBLIC_KEY_SIZE + Ci::TAG_SIZE]` is not
/// expressible on stable Rust. 160 holds a 133-byte public key plus a
/// 16-byte tag (149) with headroom; the `const` assertion in `recv_s` turns
/// any curve/cipher pair that would not fit into a compile error at the
/// instantiation.
const RECV_S_SCRATCH_SIZE: usize = 160;

pub(crate) fn recv_s<Cu, Ci, H, CP>(
    inner: &mut HandshakeInner<Cu, Ci, H, CP>,
    buffer: &mut RecvBuffer<'_>,
) -> Result<Cu::PublicKey, HandshakeError>
where
    Cu: Curve,
    Cu::PublicKey: AsRef<[u8]>,
    Ci: Cipher,
    H: Hash,
    CP: CryptoKeyProvider<Cu>,
{
    let wire_len = if inner.symmetric.has_key() {
        Cu::PUBLIC_KEY_SIZE + Ci::TAG_SIZE
    } else {
        Cu::PUBLIC_KEY_SIZE
    };
    let ciphertext = buffer.read(wire_len)?;
    // Public key size is bounded — stack-allocate the output.
    const {
        assert!(
            Cu::PUBLIC_KEY_SIZE + Ci::TAG_SIZE <= RECV_S_SCRATCH_SIZE,
            "curve public key + AEAD tag exceeds RECV_S_SCRATCH_SIZE"
        )
    };
    let mut pk_buf = [0u8; RECV_S_SCRATCH_SIZE];
    let pt_len = inner.symmetric.decrypt_and_hash(ciphertext, &mut pk_buf)?;
    let rs = Cu::public_key_from_bytes(&pk_buf[..pt_len])
        .map_err(|e| HandshakeError::InvalidPublicKey(Box::new(e)))?;
    // Reject any non-canonical on-wire encoding (see `recv_e`). The static
    // key is bound to the transcript via its ciphertext in
    // `decrypt_and_hash` above, which is unchanged; this only rejects a
    // decrypted key whose re-serialised form differs from the wire bytes.
    if rs.as_ref() != &pk_buf[..pt_len] {
        return Err(HandshakeError::NonCanonicalPublicKey);
    }
    let revealed = rs.clone();
    inner.rs = Some(rs);
    Ok(revealed)
}

pub(crate) fn do_psk<Cu, Ci, H, CP>(
    inner: &mut HandshakeInner<Cu, Ci, H, CP>,
    psk: &crate::psk::Psk,
) -> Result<(), HandshakeError>
where
    Cu: Curve,
    Ci: Cipher,
    H: Hash,
    CP: CryptoKeyProvider<Cu>,
{
    inner.symmetric.mix_key_and_hash(psk.as_bytes());
    Ok(())
}
