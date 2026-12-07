//! Post-handshake transport — a pair of directional [`CipherState`]s.

use std::fmt;

use super::Protocol;
use super::cipher::Cipher;
use super::cipher_state::{CipherState, MAX_MESSAGE_LEN};
use super::claimed::{Claimed, HandshakeId};
use super::error::HandshakeError;
use super::session_id::SessionId;
use crate::curve::Curve;

/// A completed Noise transport.
///
/// Parameterised over the [`Protocol`] descriptor that produced it —
/// e.g. `Transport<PqIK>`. The
/// protocol identity is carried at the type level with zero runtime
/// cost, allowing consumers to name the transport using their protocol
/// type alias:
///
/// ```rust
/// # use hiss::noise::{Blake2b, ChaChaPoly, MlKem768, Transport};
/// # use hiss::provider::{EphemeralOnly, ProviderExt};
/// hiss::noise! {
///     pub PqIK as "pqIK"<MlKem768, ChaChaPoly, Blake2b> {
///         <- s
///         ...
///         -> skem, e, s
///         <- ekem, skem
///     }
/// }
///
/// type MyProtocol = PqIK;
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// # let mut alice_keys = EphemeralOnly::new(rand::rng());
/// # let alice_static = alice_keys.generate::<MlKem768>()?;
/// # let mut bob_keys = EphemeralOnly::new(rand::rng());
/// # let bob_static = bob_keys.generate::<MlKem768>()?;
/// # let bob_pub = bob_keys.public(&bob_static)?;
/// # let (msg1, alice) = MyProtocol::initiator(alice_keys, &[], bob_pub)
/// #     .write_message_1(alice_static)?;
/// # let bob = MyProtocol::responder(bob_keys, &[], bob_static)?
/// #     .read_message_1(&msg1)?;
/// # let (msg2, bob) = bob.write_message_2()?;
/// // The initiator completes into a `Transport`: message 2 proved the responder.
/// let mut alice: Transport<MyProtocol> = alice.read_message_2(&msg2)?;
///
/// // The responder completes into a `PendingTransport`; `confirm` on the
/// // initiator's first record proves the initiator and hands it a transport
/// // of the same type.
/// let mut wire = [0u8; 2 + Transport::<MyProtocol>::OVERHEAD];
/// let mut got = [0u8; 2];
/// let n = alice.send(b"hi", &mut wire)?;
/// let (_, bob): (usize, Transport<MyProtocol>) = bob.confirm(&wire[..n], &mut got)?;
/// # let _ = bob;
/// # Ok(())
/// # }
/// ```
///
/// After the handshake finishes, all further communication uses two
/// [`CipherState`]s — one for each direction. The [`SessionId`]
/// uniquely identifies this session — both peers produce the same
/// value from a completed handshake.
///
/// # Delivery contract
///
/// The transport requires a **reliable, in-order, exactly-once** byte
/// stream. Each direction's nonce counter advances only on AEAD success
/// and is never reset, so the sender's counter for record *k* must meet
/// the receiver's counter for record *k*. A single **lost, reordered, or
/// duplicated** record permanently desynchronises that direction — every
/// subsequent [`receive`](Self::receive) then fails. Run the transport
/// over a reliable, ordered substrate (e.g. TCP, or TLS-style record
/// framing); it does not tolerate datagram loss or reordering on its own.
///
/// A transport-record decrypt failure is therefore **terminal**: tear the
/// session down. Do **not** retry the record, and do **not** attempt to
/// resynchronise from a counter taken off the wire — the counter is
/// implicit and never transmitted, so any "resync" value would be
/// attacker-supplied.
///
/// Ephemeral keys are `Option` because not every handshake gives a side
/// both: in a PQNoise (KEM) handshake only the initiator sends an ephemeral
/// (the responder encapsulates to it with `ekem` instead of sending its
/// own), so the initiator has `local_ephemeral` but no `remote_ephemeral`,
/// and the responder the reverse. Classical interactive patterns (IK, XK, …)
/// always produce both. One-way patterns (N, K, Kpsk0, X, pqN) complete
/// into a [`TransportSend`] for the sender and a [`TransportRecv`] for the
/// recipient, never into a `Transport`.
///
/// Every statement here that a read, [`confirm`](PendingTransport::confirm) or
/// [`vouch`](Transport::vouch) proves something assumes that neither party's
/// random number generator is predictable and that neither party's generator
/// state repeats (`SECURITY.md`, "Threat model"; [`docs/pqnoise.md`][pqnoise],
/// § Randomness: a state that repeats).
///
/// [pqnoise]: https://github.com/primetype/hiss/blob/main/docs/pqnoise.md
pub struct Transport<Proto: Protocol> {
    send: CipherState<Proto::Cipher>,
    recv: CipherState<Proto::Cipher>,
    session_id: SessionId,
    /// Our ephemeral public key for this session, if we generated one.
    local_ephemeral: Option<<Proto::Curve as Curve>::PublicKey>,
    /// The remote party's ephemeral public key, if they sent one.
    remote_ephemeral: Option<<Proto::Curve as Curve>::PublicKey>,
    /// The remote party's static public key, if the handshake
    /// established one (via a pre-message or an `s` token).
    remote_static: Option<<Proto::Curve as Curve>::PublicKey>,
    /// The handshake this transport completed, for [`vouch`](Self::vouch);
    /// [`HandshakeId::NONE`] where nothing can be vouched for.
    handshake: HandshakeId,
}

impl<Proto: Protocol> Transport<Proto> {
    pub(crate) fn new(
        send: CipherState<Proto::Cipher>,
        recv: CipherState<Proto::Cipher>,
        session_id: SessionId,
        local_ephemeral: Option<<Proto::Curve as Curve>::PublicKey>,
        remote_ephemeral: Option<<Proto::Curve as Curve>::PublicKey>,
        remote_static: Option<<Proto::Curve as Curve>::PublicKey>,
        handshake: HandshakeId,
    ) -> Self {
        Self {
            send,
            recv,
            session_id,
            local_ephemeral,
            remote_ephemeral,
            remote_static,
            handshake,
        }
    }

    /// Release a [`Claimed`] value that this transport's own handshake
    /// produced, now that the peer is authenticated.
    ///
    /// In a PQNoise (KEM) handshake, the peer's static key and the handshake
    /// payloads read while that key was known but not yet confirmed are
    /// returned as [`Claimed`]. A `Transport` exists only once the peer's
    /// static key is confirmed — directly, when this role's last handshake
    /// message confirmed it, or through
    /// [`PendingTransport::confirm`] — so the claims of **its** handshake
    /// are now facts, and `vouch` hands them over. Why that is sound is
    /// argued in [`docs/pqnoise.md`][pqnoise] (§ "Why `vouch` is sound (derived)").
    /// That argument assumes that neither party's randomness repeats: a
    /// party whose generator state repeats (a forked process, a restored
    /// snapshot, a cloned provider) can vouch for a payload its peer never
    /// sent ([`docs/pqnoise.md`][pqnoise], § Randomness: a state that repeats).
    ///
    /// [pqnoise]: https://github.com/primetype/hiss/blob/main/docs/pqnoise.md
    ///
    /// # Errors
    ///
    /// [`HandshakeError::UnrelatedClaim`] if `claimed` came from a different
    /// handshake, or this transport cannot vouch for anything: a classical
    /// (DH) handshake's transport (no `Claimed` value comes from one), or
    /// one taken with [`PendingTransport::into_unverified`]. The claim
    /// passed in is consumed and its value dropped. A refusal says nothing
    /// about the value, and does not undo a copy: [`Claimed`] is `Copy`
    /// when its value is, and a copy the caller kept can still be read
    /// with [`Claimed::into_unverified`], unchecked as before.
    pub fn vouch<T>(&self, claimed: Claimed<T>) -> Result<T, HandshakeError> {
        let (value, handshake) = claimed.into_parts();
        if self.handshake != HandshakeId::NONE && handshake == self.handshake {
            Ok(value)
        } else {
            Err(HandshakeError::UnrelatedClaim)
        }
    }

    /// The number of bytes added to each plaintext by encryption (the
    /// AEAD authentication tag). Use this to size output buffers:
    /// `plaintext.len() + Transport::OVERHEAD`.
    pub const OVERHEAD: usize = <Proto::Cipher as Cipher>::TAG_SIZE;

    /// Encrypt a transport message, writing ciphertext + tag into
    /// `output`.
    ///
    /// `output` must be at least `plaintext.len() + OVERHEAD` bytes.
    /// Returns the number of bytes written.
    ///
    /// # Errors
    ///
    /// On any error the send counter does not advance:
    ///
    /// * [`HandshakeError::OutputBufferTooSmall`] if `output` is shorter
    ///   than `plaintext.len() + OVERHEAD`;
    /// * [`HandshakeError::MessageTooLong`] if `plaintext.len() + OVERHEAD`
    ///   exceeds 65535 bytes, the Noise maximum: split the data across
    ///   records;
    /// * [`HandshakeError::NonceOverflow`] once 2^64 − 1 records have gone
    ///   out in this direction: replace the session with a new handshake.
    pub fn send(&mut self, plaintext: &[u8], output: &mut [u8]) -> Result<usize, HandshakeError> {
        self.send.encrypt_with_ad(&[], plaintext, output)
    }

    /// Decrypt a transport message, writing plaintext into `output`.
    ///
    /// `output` must be at least `ciphertext.len() - OVERHEAD` bytes.
    /// Returns the number of bytes written.
    ///
    /// Records must arrive **in order and exactly once** (see the
    /// [type-level delivery contract](Transport#delivery-contract)). On
    /// any error the receive nonce does **not** advance; treat a failure
    /// as **terminal** and tear the session down rather than retrying the
    /// record. On a [`DecryptionFailed`](HandshakeError::DecryptionFailed)
    /// error `output` must be treated as **unreadable** — do not act on its
    /// contents.
    ///
    /// # Errors
    ///
    /// * [`HandshakeError::DecryptionFailed`] if the record does not open
    ///   under this direction's key and counter (forged, corrupted,
    ///   reordered, replayed or lost before it), or is shorter than
    ///   `OVERHEAD`;
    /// * [`HandshakeError::OutputBufferTooSmall`] if `output` is shorter
    ///   than `ciphertext.len() - OVERHEAD`;
    /// * [`HandshakeError::MessageTooLong`] if `ciphertext` exceeds 65535
    ///   bytes, the Noise maximum;
    /// * [`HandshakeError::NonceOverflow`] once 2^64 − 1 records have been
    ///   received in this direction.
    pub fn receive(
        &mut self,
        ciphertext: &[u8],
        output: &mut [u8],
    ) -> Result<usize, HandshakeError> {
        self.recv.decrypt_with_ad(&[], ciphertext, output)
    }

    /// Re-key both the send and receive CipherStates.
    ///
    /// Noise spec §5.1: derives a new key from the existing key
    /// using `ENCRYPT(k, 2^64−1, "", zeros)`. The nonce counters
    /// are **not** reset — they continue from their current values.
    ///
    /// Rekeying is **application-driven**: there is no automatic rekey,
    /// and `hiss` never calls this for you. It is a forward-secrecy
    /// measure — the caller invokes it on its own schedule to limit the
    /// data encrypted under a single key. It is **not** needed to avoid
    /// nonce exhaustion: each direction has an independent 64-bit counter
    /// (~2⁶⁴ messages before [`NonceOverflow`](HandshakeError::NonceOverflow)),
    /// which is not a practical concern. Both peers must rekey in lockstep
    /// — a rekey on one side that the other does not mirror desynchronises
    /// that direction.
    ///
    /// Call it only at a point where neither side has a record in flight:
    /// a record sent under the old key and opened after the rekey fails,
    /// and a receive failure is terminal. To rekey without that
    /// coordination, [`split`](Self::split) the transport and rekey each
    /// direction on its own ([`TransportSend::rekey`],
    /// [`TransportRecv::rekey`]) after a record count your protocol fixes:
    /// the sender after sending its Nth record, the receiver after opening
    /// the Nth.
    ///
    /// # Errors
    ///
    /// Never with hiss's own ciphers: a transport is always keyed, and their
    /// `Rekey()` encryption does not fail. With a [`Cipher`] of your own,
    /// whatever its `encrypt` returns; the send direction may then be
    /// rekeyed and the receive direction not, so end the session.
    pub fn rekey(&mut self) -> Result<(), HandshakeError> {
        self.send.rekey()?;
        self.recv.rekey()?;
        Ok(())
    }

    /// The unique identifier for this session: the Noise handshake hash.
    ///
    /// Exactly the handshake hash `h` after the final handshake message
    /// (Noise §5.2), with no further derivation:
    /// [`Hash::HASH_LEN`](crate::noise::Hash::HASH_LEN) bytes, the value
    /// `snow` returns from `get_handshake_hash()`. Public, the same on both
    /// peers, usable as channel binding. See [`SessionId`].
    pub fn session_id(&self) -> &SessionId {
        &self.session_id
    }

    /// Our ephemeral public key for this session, if we generated one.
    ///
    /// Always `Some` for classical interactive patterns (IK, XK, …). In a
    /// PQNoise handshake, `Some` for the initiator and `None` for the
    /// responder, which sends no ephemeral.
    pub fn local_ephemeral(&self) -> Option<&<Proto::Curve as Curve>::PublicKey> {
        self.local_ephemeral.as_ref()
    }

    /// The remote party's ephemeral public key, if they sent one.
    ///
    /// Always `Some` for classical interactive patterns (IK, XK, …). In a
    /// PQNoise handshake, `Some` for the responder and `None` for the
    /// initiator, whose peer sends no ephemeral.
    pub fn remote_ephemeral(&self) -> Option<&<Proto::Curve as Curve>::PublicKey> {
        self.remote_ephemeral.as_ref()
    }

    /// The remote party's static public key, if the handshake established
    /// one (via a pre-message or an `s` token).
    ///
    /// What stands behind it depends on where this transport came from:
    ///
    /// - a KEM handshake that completed into a `Transport`, or
    ///   [`PendingTransport::confirm`]: a key whose private half the peer
    ///   has proven it holds, by decapsulating;
    /// - a DH handshake: the key the handshake received or was configured
    ///   with. Whether completing proved that the peer holds its private
    ///   half depends on the pattern and the side (Noise §7.7): the
    ///   initiator of NK, NX, KK, KX, XK, XX, IK, IKpsk1 and IX, and the
    ///   responder of XN, XK and XX, complete with it proven; a KN, IN, KX
    ///   or IX responder completes with it unproven, and a KK, IK or IKpsk1
    ///   responder with only message 1's `ss` behind it (vulnerable to
    ///   key-compromise impersonation), until the initiator's first
    ///   transport message arrives — see `SECURITY.md`, "Mutual
    ///   authentication is conditional";
    /// - [`PendingTransport::into_unverified`]: the key the peer
    ///   **claimed**, which hiss never proves — after a forged handshake it
    ///   can be anyone's key. The first record from the peer that opens
    ///   under this transport's receive key is the proof, and the
    ///   application observes it (see that method).
    ///
    /// `None` only for patterns whose peer is anonymous (e.g. `NN`, or
    /// the responder's view of `N`/`NK`).
    pub fn remote_static(&self) -> Option<&<Proto::Curve as Curve>::PublicKey> {
        self.remote_static.as_ref()
    }

    /// Split the transport into independent send and receive halves.
    ///
    /// Each half owns its own [`CipherState`] and a clone of the peer
    /// keys and the [`SessionId`].
    pub fn split(self) -> (TransportSend<Proto>, TransportRecv<Proto>) {
        let send = TransportSend {
            cipher: self.send,
            session_id: self.session_id.clone(),
            local_ephemeral: self.local_ephemeral.clone(),
            remote_ephemeral: self.remote_ephemeral.clone(),
            remote_static: self.remote_static.clone(),
        };
        let recv = TransportRecv {
            cipher: self.recv,
            session_id: self.session_id,
            local_ephemeral: self.local_ephemeral,
            remote_ephemeral: self.remote_ephemeral,
            remote_static: self.remote_static,
        };
        (send, recv)
    }

    /// Consume the transport, yielding its directional [`CipherState`]s and
    /// the [`SessionId`].
    ///
    /// A crate-internal bridge that lets the sibling `datagram` module
    /// build the [`DatagramSend`](super::datagram::DatagramSend) /
    /// [`DatagramRecv`](super::datagram::DatagramRecv) pair from a
    /// completed transport (see
    /// [`into_datagram`](Self::into_datagram)). The ephemeral public keys are
    /// dropped: the datagram halves carry none, because a datagram protocol
    /// re-handshakes rather than inspecting them.
    pub(crate) fn into_cipher_states(
        self,
    ) -> (
        CipherState<Proto::Cipher>,
        CipherState<Proto::Cipher>,
        SessionId,
    ) {
        (self.send, self.recv, self.session_id)
    }
}

/// A send-only transport: the send half of a split [`Transport`], or the
/// whole transport of a one-way pattern's **sender** (N, K, Kpsk0, X, pqN),
/// which has no receive direction.
///
/// Owns the outbound [`CipherState`] and both ephemeral public keys.
pub struct TransportSend<Proto: Protocol> {
    cipher: CipherState<Proto::Cipher>,
    session_id: SessionId,
    local_ephemeral: Option<<Proto::Curve as Curve>::PublicKey>,
    remote_ephemeral: Option<<Proto::Curve as Curve>::PublicKey>,
    remote_static: Option<<Proto::Curve as Curve>::PublicKey>,
}

impl<Proto: Protocol> TransportSend<Proto> {
    /// The send-only transport of a one-way pattern's sender: the
    /// sending direction's cipher, and no receive direction at all.
    pub(crate) fn one_way(
        cipher: CipherState<Proto::Cipher>,
        session_id: SessionId,
        local_ephemeral: Option<<Proto::Curve as Curve>::PublicKey>,
        remote_static: Option<<Proto::Curve as Curve>::PublicKey>,
    ) -> Self {
        Self {
            cipher,
            session_id,
            local_ephemeral,
            remote_ephemeral: None,
            remote_static,
        }
    }

    /// The number of bytes added to each plaintext by encryption.
    pub const OVERHEAD: usize = <Proto::Cipher as Cipher>::TAG_SIZE;

    /// Encrypt a transport message, writing ciphertext + tag into `output`.
    ///
    /// `output` must be at least `plaintext.len() + OVERHEAD` bytes.
    /// Returns the number of bytes written.
    ///
    /// # Errors
    ///
    /// On any error the send counter does not advance:
    ///
    /// * [`HandshakeError::OutputBufferTooSmall`] if `output` is shorter
    ///   than `plaintext.len() + OVERHEAD`;
    /// * [`HandshakeError::MessageTooLong`] if `plaintext.len() + OVERHEAD`
    ///   exceeds 65535 bytes, the Noise maximum: split the data across
    ///   records;
    /// * [`HandshakeError::NonceOverflow`] once 2^64 − 1 records have gone
    ///   out in this direction: replace the session with a new handshake.
    pub fn encrypt(
        &mut self,
        plaintext: &[u8],
        output: &mut [u8],
    ) -> Result<usize, HandshakeError> {
        self.cipher.encrypt_with_ad(&[], plaintext, output)
    }

    /// Re-key the send cipher.
    ///
    /// The peer must rekey its receive direction
    /// ([`TransportRecv::rekey`]) after opening the last record sent before
    /// this call; see [`Transport::rekey`] for a record count that keeps
    /// both sides at the same point.
    ///
    /// # Errors
    ///
    /// Never with hiss's own ciphers: the half is always keyed, and their
    /// `Rekey()` encryption does not fail. With a [`Cipher`] of your own,
    /// whatever its `encrypt` returns; the key is then unchanged.
    pub fn rekey(&mut self) -> Result<(), HandshakeError> {
        self.cipher.rekey()
    }

    /// The session identifier — same value on both halves: the Noise
    /// handshake hash `h` (see [`Transport::session_id`]).
    pub fn session_id(&self) -> &SessionId {
        &self.session_id
    }

    /// Our ephemeral public key for this session.
    pub fn local_ephemeral(&self) -> Option<&<Proto::Curve as Curve>::PublicKey> {
        self.local_ephemeral.as_ref()
    }

    /// The remote party's ephemeral public key for this session.
    pub fn remote_ephemeral(&self) -> Option<&<Proto::Curve as Curve>::PublicKey> {
        self.remote_ephemeral.as_ref()
    }

    /// The remote party's static public key, if the handshake
    /// established one.
    ///
    /// For a half split from a [`Transport`] it carries exactly what
    /// [`Transport::remote_static`] carried: in particular, after
    /// [`PendingTransport::into_unverified`] it is the key the peer
    /// **claimed**, which hiss never proves. For the sender of a one-way
    /// pattern (N, K, Kpsk0, X, pqN) this is the key it encrypted to:
    /// configured, never confirmed — a one-way pattern cannot prove the
    /// recipient holds it.
    pub fn remote_static(&self) -> Option<&<Proto::Curve as Curve>::PublicKey> {
        self.remote_static.as_ref()
    }
}

/// A receive-only transport: the receive half of a split [`Transport`], or
/// the whole transport of a one-way pattern's **recipient** (N, K, Kpsk0, X,
/// pqN), which must never send (Noise §7.4) and so holds no send cipher.
///
/// Owns the inbound [`CipherState`] and both ephemeral public keys.
pub struct TransportRecv<Proto: Protocol> {
    cipher: CipherState<Proto::Cipher>,
    session_id: SessionId,
    local_ephemeral: Option<<Proto::Curve as Curve>::PublicKey>,
    remote_ephemeral: Option<<Proto::Curve as Curve>::PublicKey>,
    remote_static: Option<<Proto::Curve as Curve>::PublicKey>,
}

impl<Proto: Protocol> TransportRecv<Proto> {
    /// The receive-only transport of a one-way pattern's recipient: the
    /// receiving direction's cipher, and no sending direction at all — a
    /// one-way recipient must never send (Noise §7.4).
    pub(crate) fn one_way(
        cipher: CipherState<Proto::Cipher>,
        session_id: SessionId,
        remote_ephemeral: Option<<Proto::Curve as Curve>::PublicKey>,
        remote_static: Option<<Proto::Curve as Curve>::PublicKey>,
    ) -> Self {
        Self {
            cipher,
            session_id,
            local_ephemeral: None,
            remote_ephemeral,
            remote_static,
        }
    }

    /// The number of bytes added to each plaintext by encryption.
    pub const OVERHEAD: usize = <Proto::Cipher as Cipher>::TAG_SIZE;

    /// Decrypt a transport message, writing plaintext into `output`.
    ///
    /// `output` must be at least `ciphertext.len() - OVERHEAD` bytes.
    /// Returns the number of bytes written.
    ///
    /// Records must arrive **in order and exactly once** (see the
    /// [`Transport` delivery contract](Transport#delivery-contract)). On
    /// any error the receive nonce does **not** advance; a failure is
    /// **terminal** — tear the session down rather than retrying or
    /// resynchronising from the wire. On any error treat `output` as
    /// **unreadable**.
    ///
    /// # Errors
    ///
    /// * [`HandshakeError::DecryptionFailed`] if the record does not open
    ///   under this direction's key and counter (forged, corrupted,
    ///   reordered, replayed or lost before it), or is shorter than
    ///   `OVERHEAD`;
    /// * [`HandshakeError::OutputBufferTooSmall`] if `output` is shorter
    ///   than `ciphertext.len() - OVERHEAD`;
    /// * [`HandshakeError::MessageTooLong`] if `ciphertext` exceeds 65535
    ///   bytes, the Noise maximum;
    /// * [`HandshakeError::NonceOverflow`] once 2^64 − 1 records have been
    ///   received in this direction.
    pub fn decrypt(
        &mut self,
        ciphertext: &[u8],
        output: &mut [u8],
    ) -> Result<usize, HandshakeError> {
        self.cipher.decrypt_with_ad(&[], ciphertext, output)
    }

    /// Re-key the receive cipher.
    ///
    /// Call it after opening the last record the peer sent before its own
    /// send-side rekey ([`TransportSend::rekey`]); a record opened under the
    /// wrong key fails, and a receive failure is terminal. See
    /// [`Transport::rekey`] for a record count that keeps both sides at the
    /// same point.
    ///
    /// # Errors
    ///
    /// Never with hiss's own ciphers: the half is always keyed, and their
    /// `Rekey()` encryption does not fail. With a [`Cipher`] of your own,
    /// whatever its `encrypt` returns; the key is then unchanged.
    pub fn rekey(&mut self) -> Result<(), HandshakeError> {
        self.cipher.rekey()
    }

    /// The session identifier — same value on both halves: the Noise
    /// handshake hash `h` (see [`Transport::session_id`]).
    pub fn session_id(&self) -> &SessionId {
        &self.session_id
    }

    /// Our ephemeral public key for this session.
    pub fn local_ephemeral(&self) -> Option<&<Proto::Curve as Curve>::PublicKey> {
        self.local_ephemeral.as_ref()
    }

    /// The remote party's ephemeral public key for this session.
    pub fn remote_ephemeral(&self) -> Option<&<Proto::Curve as Curve>::PublicKey> {
        self.remote_ephemeral.as_ref()
    }

    /// The remote party's static public key, if the handshake
    /// established one.
    ///
    /// For a half split from a [`Transport`] it carries exactly what
    /// [`Transport::remote_static`] carried: in particular, after
    /// [`PendingTransport::into_unverified`] it is the key the peer
    /// **claimed**, which hiss never proves. For the recipient of a one-way
    /// pattern with a sender static (K, Kpsk0, X) it is the sender's key as
    /// `ss` verified it: the message could only come from that key's holder or
    /// from someone holding the recipient's own static private key (and,
    /// for Kpsk0, the PSK), and nothing stops it being replayed (Noise
    /// §7.7, payload security property 1).
    pub fn remote_static(&self) -> Option<&<Proto::Curve as Curve>::PublicKey> {
        self.remote_static.as_ref()
    }
}

// ═══════════════════════════════════════════════════════════════
//  Deferred authentication: the pending transport
// ═══════════════════════════════════════════════════════════════

/// A completed PQNoise handshake whose peer has **not yet proven** its
/// static key.
///
/// In a KEM handshake a static key is proven only when its owner sends
/// something under a key that depends on a secret encapsulated to it. In 11
/// of the 13 interactive PQNoise patterns hiss ships (10 of the paper's 12,
/// and pqIKpsk1) one side's last handshake step is the `skem` to its peer's
/// static key, so that side completes before the proof can arrive: the
/// proof is the peer's **first transport record**.
/// `noise!` returns this type to that side (the responder of pqKN, pqKK,
/// pqXN, pqXK, pqXX, pqIN, pqIK and pqIKpsk1; the initiator of pqNX, pqKX
/// and pqIX — see [`docs/pqnoise.md`][pqnoise]).
///
/// It can [`send`](Self::send): what it sends is readable only by the
/// holder of the claimed key's private half, but has only **weak forward
/// secrecy** until confirmation — an active attacker who forged the peer's
/// side of the handshake and later steals the claimed static key can read
/// it. It exposes the peer only as [`claimed_static`](Self::claimed_static),
/// and nothing else of a `Transport`: no receive (the first record goes to
/// [`confirm`](Self::confirm)), no `split`, no datagram conversion, no
/// rekey, no session id.
///
/// There are two ways on, and both are supported:
///
/// * [`confirm`](Self::confirm) decrypts the peer's first transport record —
///   a record that only the true holder of the claimed key could have
///   produced — and turns this into a full [`Transport`], whose
///   [`remote_static`](Transport::remote_static) is then proven and whose
///   [`vouch`](Transport::vouch) releases the handshake's [`Claimed`]
///   payloads. It reads records in order, on a stream.
/// * [`into_unverified`](Self::into_unverified) hands the `Transport` over
///   without that check, for an application that confirms the peer
///   itself — for example one that runs the session over datagrams
///   (`into_unverified()`, then [`into_datagram`](Transport::into_datagram)
///   or [`into_datagram_with_epoch`](Transport::into_datagram_with_epoch)),
///   where the in-order `confirm` does not apply. The first record from the
///   peer that opens is then the same proof `confirm` gives; what the
///   application takes on is listed on that method.
///
/// If the application protocol has this side speak first, the peer must
/// still send one record before this side can trust it (an empty one is
/// enough).
///
/// Every statement here that a read, [`confirm`](PendingTransport::confirm) or
/// [`vouch`](Transport::vouch) proves something assumes that neither party's
/// random number generator is predictable and that neither party's generator
/// state repeats (`SECURITY.md`, "Threat model"; [`docs/pqnoise.md`][pqnoise],
/// § Randomness: a state that repeats).
///
/// [pqnoise]: https://github.com/primetype/hiss/blob/main/docs/pqnoise.md
#[must_use = "a pending transport's peer is proven only by `confirm()`, or by the application after `into_unverified()`"]
pub struct PendingTransport<Proto: Protocol> {
    transport: Transport<Proto>,
}

impl<Proto: Protocol> PendingTransport<Proto> {
    /// Wrap a completed transport whose peer static is still a claim.
    /// `transport.remote_static` must be `Some`.
    pub(crate) fn new(transport: Transport<Proto>) -> Self {
        Self { transport }
    }

    /// The number of bytes added to each plaintext by encryption.
    pub const OVERHEAD: usize = <Proto::Cipher as Cipher>::TAG_SIZE;

    /// Encrypt a transport record to the peer, writing ciphertext + tag into
    /// `output` (at least `plaintext.len() + OVERHEAD` bytes). Returns the
    /// number of bytes written.
    ///
    /// Readable only by the holder of the [claimed](Self::claimed_static)
    /// static key. **Weak forward secrecy until [`confirm`](Self::confirm)
    /// succeeds**: if the peer's side of the handshake was forged, an
    /// attacker who later obtains the claimed static private key can read
    /// what is sent now.
    ///
    /// # Errors
    ///
    /// As for [`Transport::send`].
    pub fn send(&mut self, plaintext: &[u8], output: &mut [u8]) -> Result<usize, HandshakeError> {
        self.transport.send(plaintext, output)
    }

    /// The peer's static public key — **claimed**, not proven, until
    /// [`confirm`](Self::confirm) succeeds.
    pub fn claimed_static(&self) -> Claimed<&<Proto::Curve as Curve>::PublicKey> {
        let key = self
            .transport
            .remote_static
            .as_ref()
            .expect("a pending transport always has a claimed peer static");
        Claimed::new(key, self.transport.handshake)
    }

    /// Decrypt the peer's **first** transport record into `output`, proving
    /// the peer's static key, and complete into a confirmed [`Transport`].
    ///
    /// On success returns the plaintext length and the `Transport`; its
    /// [`remote_static`](Transport::remote_static) is the key that was
    /// claimed, now proven, and its [`vouch`](Transport::vouch) releases this
    /// handshake's [`Claimed`] values.
    ///
    /// # Errors
    ///
    /// * [`ConfirmError::Retry`] — `output` is shorter than the record's
    ///   plaintext (`record.len() - OVERHEAD`). Checked before any
    ///   decryption: the record may be valid, so the pending transport is
    ///   handed back untouched to retry with a large enough buffer.
    /// * [`ConfirmError::Failed`] — anything that touches the record's
    ///   authenticity: a record shorter than a tag, longer than the Noise
    ///   maximum, or that fails to decrypt
    ///   ([`DecryptionFailed`](HandshakeError::DecryptionFailed)). The peer
    ///   is unproven and the pending transport is gone: tear the session
    ///   down.
    pub fn confirm(
        mut self,
        record: &[u8],
        output: &mut [u8],
    ) -> Result<(usize, Transport<Proto>), ConfirmError<Proto>> {
        let tag = <Proto::Cipher as Cipher>::TAG_SIZE;
        if record.len() > MAX_MESSAGE_LEN {
            return Err(ConfirmError::Failed(HandshakeError::MessageTooLong {
                len: record.len(),
            }));
        }
        if record.len() < tag {
            return Err(ConfirmError::Failed(HandshakeError::DecryptionFailed));
        }
        let needed = record.len() - tag;
        if output.len() < needed {
            return Err(ConfirmError::Retry {
                error: HandshakeError::OutputBufferTooSmall {
                    needed,
                    actual: output.len(),
                },
                pending: self,
            });
        }
        match self.transport.receive(record, output) {
            Ok(n) => Ok((n, self.transport)),
            Err(error) => Err(ConfirmError::Failed(error)),
        }
    }

    /// Take the transport without confirming the peer here: its
    /// [`remote_static`](Transport::remote_static) returns the claimed key,
    /// which hiss has not proven and does not check later.
    ///
    /// This is the supported path for an application that confirms the peer
    /// itself. The usual case is a session run in datagram mode —
    /// `into_unverified()`, then [`into_datagram`](Transport::into_datagram)
    /// or [`into_datagram_with_epoch`](Transport::into_datagram_with_epoch) —
    /// where records arrive in any order and the in-order
    /// [`confirm`](Self::confirm) does not apply. Such an application takes
    /// on what `confirm` would have done:
    ///
    /// * **Until a record from the peer opens** under this transport's
    ///   receive key, [`remote_static`](Transport::remote_static) (on the
    ///   transport, and on the halves [`split`](Transport::split) returns;
    ///   the datagram halves carry no peer key, so an application in
    ///   datagram mode keeps the claimed key beside the session itself) is
    ///   the key the peer *claimed* and nothing more — after a forged
    ///   handshake it can be anyone's key; what this side sends has only
    ///   **weak forward secrecy**, as for [`send`](Self::send); and this
    ///   handshake's [`Claimed`] values are unproven.
    /// * **The first record that opens is the proof `confirm` gives.** The
    ///   receive key depends on the secret this side encapsulated to the
    ///   claimed static key, which only that key's holder can decapsulate,
    ///   and on this side's own fresh coins, so only that holder, in this
    ///   session, can seal a record that opens under it. In datagram mode
    ///   this holds for a record at **any counter** and with **any
    ///   associated data**: the proof is the key, not the record's position,
    ///   and the associated data is authenticated but not secret. With
    ///   [`into_datagram_with_epoch`](Transport::into_datagram_with_epoch)'s
    ///   ratchet, a record in epoch `e` opens under the receive key with
    ///   `Rekey()` applied `e` times, which only that receive key yields, so
    ///   the same holds in every epoch.
    /// * **A record that fails to open proves nothing**, about the peer or
    ///   against it: anyone can send one. In datagram mode
    ///   [`DatagramRecv::decrypt_at`](super::DatagramRecv::decrypt_at) leaves
    ///   the receive half usable after any error it returns, and none of
    ///   them is about the session, so a forgery need not end it; drop the
    ///   record and keep waiting for one that opens, within a
    ///   liveness bound of your own. A genuine record more than
    ///   [`MAX_EPOCH_JUMP`](super::datagram::MAX_EPOCH_JUMP) epochs ahead of
    ///   the receive half does not open either: that is a liveness matter,
    ///   not evidence against the peer. (In stream mode a failed
    ///   [`receive`](Transport::receive) is terminal, as always.)
    /// * **hiss cannot vouch on this path.** The returned transport — and
    ///   anything split or converted from it — cannot
    ///   [`vouch`](Transport::vouch) for anything
    ///   ([`HandshakeError::UnrelatedClaim`]): release this handshake's
    ///   [`Claimed`] values with [`Claimed::into_unverified`], on your own
    ///   judgement, once that first record has opened.
    ///
    /// The transport does not record when that first record opened: keeping
    /// track of it is the application's part of this path.
    pub fn into_unverified(self) -> Transport<Proto> {
        let mut transport = self.transport;
        transport.handshake = HandshakeId::NONE;
        transport
    }
}

/// Prints the type name and the [`SessionId`] only: nothing of the keys,
/// their counters or the peer's keys.
impl<Proto: Protocol> fmt::Debug for Transport<Proto> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Transport")
            .field("session_id", &self.session_id)
            .finish_non_exhaustive()
    }
}

/// Prints the type name and the [`SessionId`] only, as for [`Transport`].
impl<Proto: Protocol> fmt::Debug for TransportSend<Proto> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TransportSend")
            .field("session_id", &self.session_id)
            .finish_non_exhaustive()
    }
}

/// Prints the type name and the [`SessionId`] only, as for [`Transport`].
impl<Proto: Protocol> fmt::Debug for TransportRecv<Proto> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TransportRecv")
            .field("session_id", &self.session_id)
            .finish_non_exhaustive()
    }
}

impl<Proto: Protocol> fmt::Debug for PendingTransport<Proto> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingTransport")
            .field("peer", &"claimed, not yet confirmed")
            .finish_non_exhaustive()
    }
}

/// Why [`PendingTransport::confirm`] did not complete.
#[non_exhaustive]
pub enum ConfirmError<Proto: Protocol> {
    /// A local, pre-decryption error — the output buffer is too small. The
    /// record was not touched: retry with `pending` and a large enough
    /// buffer.
    #[non_exhaustive]
    Retry {
        /// The pending transport, unchanged.
        pending: PendingTransport<Proto>,
        /// What was wrong ([`HandshakeError::OutputBufferTooSmall`]).
        error: HandshakeError,
    },
    /// The record did not confirm the peer. The pending transport is gone;
    /// tear the session down.
    Failed(HandshakeError),
}

impl<Proto: Protocol> ConfirmError<Proto> {
    /// The underlying error, whichever kind this is.
    pub fn error(&self) -> &HandshakeError {
        match self {
            Self::Retry { error, .. } | Self::Failed(error) => error,
        }
    }
}

impl<Proto: Protocol> fmt::Debug for ConfirmError<Proto> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Retry { pending, error } => f
                .debug_struct("Retry")
                .field("pending", pending)
                .field("error", error)
                .finish(),
            Self::Failed(error) => f.debug_tuple("Failed").field(error).finish(),
        }
    }
}

/// The kind only: the underlying error is the
/// [`source`](std::error::Error::source), not repeated here.
impl<Proto: Protocol> fmt::Display for ConfirmError<Proto> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Retry { .. } => f.write_str("confirmation not attempted, retry"),
            Self::Failed(_) => f.write_str("peer not confirmed"),
        }
    }
}

impl<Proto: Protocol> std::error::Error for ConfirmError<Proto> {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(self.error())
    }
}

impl<Proto: Protocol> From<ConfirmError<Proto>> for HandshakeError {
    /// The underlying error; a [`Retry`](ConfirmError::Retry)'s pending
    /// transport is dropped.
    fn from(e: ConfirmError<Proto>) -> Self {
        match e {
            ConfirmError::Retry { error, .. } | ConfirmError::Failed(error) => error,
        }
    }
}
