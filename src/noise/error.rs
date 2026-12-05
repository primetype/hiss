//! Noise handshake errors.

use super::cipher_state::MAX_MESSAGE_LEN;

/// Errors that can occur during a Noise handshake.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum HandshakeError {
    /// A cryptographic operation of this side failed — DH, key generation, or
    /// a KEM encapsulation or decapsulation — or a closure passed to a
    /// `read_message_N_with` returned it.
    ///
    /// With hiss's own providers, and unless your own `read_message_N_with`
    /// closure returned it, it never reports a property of the peer's bytes:
    /// those are the other variants. A provider you bring can make it one — a
    /// [`KemProvider`](crate::provider::KemProvider) that breaks its
    /// contract, or a [`DhProvider`](crate::provider::DhProvider) that
    /// rejects some peer keys. So treat it exactly like a failed tag in what
    /// you send back to the peer.
    ///
    /// The underlying curve/provider error is preserved as the
    /// [`source`](std::error::Error::source).
    #[error("crypto operation failed: {0}")]
    Crypto(#[source] Box<dyn std::error::Error + Send + Sync>),

    /// The incoming message is shorter than expected.
    #[error("incoming message too short — expected more data")]
    MessageTooShort,

    /// AEAD decryption failed — authentication tag mismatch.
    #[error("decryption failed — authentication tag mismatch")]
    DecryptionFailed,

    /// A local static key was required but not provided.
    #[error("missing local static key")]
    MissingStaticKey,

    /// A local ephemeral key was expected but has not been generated.
    #[error("missing local ephemeral key")]
    MissingEphemeralKey,

    /// The remote party's static public key was required but not available.
    #[error("missing remote static public key")]
    MissingRemoteStatic,

    /// The remote party's ephemeral public key was expected but not received.
    #[error("missing remote ephemeral public key")]
    MissingRemoteEphemeral,

    /// This side's own nonce counter reached `u64::MAX` (2^64 − 1), the
    /// value Noise reserves for `Rekey()`: 2^64 − 1 records have gone through
    /// that direction. It comes only from a send, or from an in-order receive
    /// ([`Transport::receive`](super::Transport::receive),
    /// [`TransportRecv::decrypt`](super::TransportRecv::decrypt)), where the
    /// counter is this side's own and advances by one per record; nothing a
    /// peer writes into a record produces it. The session has to be replaced
    /// by a new handshake: `rekey` changes the key, not the counter.
    ///
    /// [`DatagramRecv::decrypt_at`](super::DatagramRecv::decrypt_at) never
    /// returns it: a datagram claiming counter `u64::MAX` fails with
    /// [`DecryptionFailed`](Self::DecryptionFailed).
    #[error("nonce counter exhausted — start a new session")]
    NonceOverflow,

    /// A public key could not be deserialised from the wire.
    #[error("invalid public key: {0}")]
    InvalidPublicKey(#[source] Box<dyn std::error::Error + Send + Sync>),

    /// A peer public key was not in its canonical on-wire encoding
    /// (e.g. a P-256 key sent compressed or with trailing bytes on the
    /// fixed-width uncompressed wire field).
    #[error("peer public key is not in canonical wire encoding")]
    NonCanonicalPublicKey,

    /// A message exceeds the Noise 65535-byte maximum length (spec §3).
    #[error("message too long: {len} bytes exceeds the {MAX_MESSAGE_LEN}-byte Noise maximum")]
    MessageTooLong {
        /// Length of the offending message (on the wire, including any tag).
        len: usize,
    },

    /// The output buffer is too small for the result.
    #[error("output buffer too small: need {needed} bytes, got {actual}")]
    OutputBufferTooSmall {
        /// Minimum required buffer size.
        needed: usize,
        /// Actual buffer size provided.
        actual: usize,
    },

    /// Rekey was called on a CipherState without a key.
    #[error("cannot rekey — no key has been established")]
    RekeyWithoutKey,

    /// The caller rejected the peer mid-handshake — e.g. a PSK-lookup
    /// closure found no pre-shared key enrolled for the identity the
    /// handshake just revealed.
    #[error("peer rejected: {reason}")]
    PeerRejected {
        /// Why the peer was rejected.
        reason: String,
    },

    /// A KEM (PQNoise) handshake was about to encrypt — a static key, an
    /// `skem` ciphertext, a payload, or (at the end of the handshake)
    /// transport data — under keys that carry none of this party's own fresh
    /// material, so the peer alone would have determined the key, and a
    /// replayed or repeated message would reuse key and nonce.
    ///
    /// `noise!` rejects every pattern that could reach this at expansion
    /// time, so a generated handshake never returns it; it is the run-time
    /// guard behind that rule, for a handshake driven any other way. Nothing
    /// was encrypted and no randomness was drawn for the refused step. See
    /// `docs/pqnoise.md`.
    #[error("refused to encrypt: no fresh key material of our own mixed into the handshake yet")]
    FreshnessViolation,

    /// [`Transport::vouch`](super::Transport::vouch) was handed a
    /// [`Claimed`](super::Claimed) value that this transport's handshake did
    /// not produce (or the transport cannot vouch for anything, e.g. one
    /// taken with
    /// [`PendingTransport::into_unverified`](super::PendingTransport::into_unverified)).
    #[error("this transport cannot vouch for a claimed value from another handshake")]
    UnrelatedClaim,

    /// A PQNoise (KEM) handshake was asked to complete into a full
    /// [`Transport`](super::Transport) while the peer's static key is still
    /// unconfirmed: the peer has not yet sent anything after this party's
    /// `skem` to it. Such a role completes into a
    /// [`PendingTransport`](super::PendingTransport), which `noise!` always
    /// generates. Also refused: a `PendingTransport` for a peer static this
    /// party never sent an `skem` to (nothing the peer sends can then
    /// confirm it), and either completion after the peer static was
    /// replaced — a confirmation belongs to the key it challenged. Only a
    /// handshake driven by hand through the `#[doc(hidden)]` support
    /// functions can reach this error.
    #[error("refused to complete: the peer's static key is not confirmed yet")]
    UnconfirmedPeer,

    /// An I/O error occurred while reading or writing the handshake
    /// transcript.
    ///
    /// The generated state machine performs no I/O, so nothing in the
    /// handshake itself produces this today. It is retained because
    /// callers moving their own `std::io` failures through a
    /// [`HandshakeError`](Self) have somewhere to put them.
    #[error("handshake I/O error: {0}")]
    Io(#[from] std::io::Error),
}
