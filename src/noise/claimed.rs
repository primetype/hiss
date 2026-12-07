//! Values a handshake has received but not yet authenticated.
//!
//! In a PQNoise (KEM) handshake, a party learns its peer's static key —
//! pre-shared, or read off the wire — some time before the peer proves it
//! holds the private half. Until then the key is a **claim**, and so is
//! every handshake payload read from a sender whose static key is known but
//! not yet confirmed: anyone can send a message naming any static key.
//! `noise!` returns those values wrapped in [`Claimed`], which offers
//! nothing but two deliberately named ways out:
//!
//! * [`Transport::vouch`](super::Transport::vouch) — the checked one: the
//!   confirmed transport of the **same** handshake releases the value,
//!   once the peer has proven its static key.
//! * [`Claimed::unverified`] / [`Claimed::into_unverified`] — the unchecked
//!   one, for a caller that has a reason to look at a claim before it is
//!   proven (an allow-list filter, a log line), or that confirms the peer
//!   itself on the
//!   [`PendingTransport::into_unverified`](super::PendingTransport::into_unverified)
//!   path, and is willing to say so at the call site.
//!
//! The peer's static key has one more way out, which is not on `Claimed`:
//! [`PendingTransport::into_unverified`](super::PendingTransport::into_unverified)
//! returns a [`Transport`](super::Transport) whose
//! [`remote_static`](super::Transport::remote_static) is that key without
//! the wrapper, and still unproven. There the unchecked step is the
//! `into_unverified()` call, not the read that follows it.
//!
//! Which values are claimed, pattern by pattern, is listed in
//! [`docs/pqnoise.md`][pqnoise].
//!
//! [pqnoise]: https://github.com/primetype/hiss/blob/main/docs/pqnoise.md

use std::fmt;

/// Identifies one handshake, so that a [`Claimed`] value can only be
/// vouched for by the transport its own handshake produced.
///
/// Drawn from a process-wide counter, never from the handshake's RNG (so
/// assigning one does not shift a scripted RNG's draws). `0` means "no
/// handshake" and never vouches.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct HandshakeId(u64);

#[cfg(target_has_atomic = "64")]
fn next_raw_id() -> u64 {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
}

// A target without 64-bit atomics counts in `usize`; after `usize::MAX`
// handshakes in one process the counter wraps and two handshakes could share
// an id. That only lets a `Claimed` value from one handshake be vouched for
// by another's transport, which is a misuse path, not a cryptographic one.
#[cfg(not(target_has_atomic = "64"))]
fn next_raw_id() -> u64 {
    static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(1);
    NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed) as u64
}

impl HandshakeId {
    /// The id of no handshake: a transport carrying it vouches for nothing.
    pub(crate) const NONE: Self = Self(0);

    /// A fresh id, never [`NONE`](Self::NONE).
    pub(crate) fn fresh() -> Self {
        loop {
            let id = next_raw_id();
            if id != 0 {
                return Self(id);
            }
        }
    }
}

/// A value a handshake received from a peer whose static key it has **not
/// yet confirmed**: a claim, not proof.
///
/// Returned by the state machines `noise!` generates for PQNoise (KEM)
/// patterns — the peer's static key, through `claimed_static()` and the
/// identity hook of `read_message_N_with`, and each handshake payload read
/// while the sender's static key is known but unconfirmed. Anyone can send a
/// handshake message that names any static key; the claim becomes a fact
/// only when the peer proves it holds the private half, which in a KEM
/// handshake happens when it sends under a key that depends on a secret
/// encapsulated to that static key.
///
/// There is no `Deref`, no `AsRef` and no `PartialEq`: a claimed value
/// cannot be used as the value by accident. Release it with
/// [`Transport::vouch`](super::Transport::vouch) once the peer is
/// confirmed — only the transport of the same handshake can vouch for it —
/// or read it, visibly unchecked, with [`unverified`](Self::unverified) /
/// [`into_unverified`](Self::into_unverified). The unchecked read is also
/// how an application on the
/// [`PendingTransport::into_unverified`](super::PendingTransport::into_unverified)
/// path releases a claim, once it has seen a record from the peer open.
///
/// A claim is a label on a value, not a single-use token. `Claimed<T>` is
/// `Clone` when `T` is and `Copy` when `T` is, and a copy carries the mark
/// of the same handshake: the transport that vouches for the original
/// vouches for the copy, and no other transport does. A copy therefore
/// opens no way out that the unchecked read does not already offer. Nor
/// does a `vouch` that refuses take that read away: `into_unverified` on a
/// copy the caller kept still compiles, and is as unchecked as it was
/// before the call. What marks an unchecked use is its name at the call
/// site, not how many times the claim can be used.
///
/// ```
/// # use hiss::noise::Claimed;
/// fn print_claim(claimed: &Claimed<[u8; 4]>) {
///     // The unchecked read is spelled out at the call site.
///     println!("peer claims {:?}", claimed.unverified());
/// }
/// ```
#[must_use = "a claimed value is released by `Transport::vouch` or read with `unverified()`"]
pub struct Claimed<T> {
    value: T,
    handshake: HandshakeId,
}

impl<T> Claimed<T> {
    /// Wrap `value` as a claim made during handshake `handshake`.
    pub(crate) fn new(value: T, handshake: HandshakeId) -> Self {
        Self { value, handshake }
    }

    /// Unwrap, for [`Transport::vouch`](super::Transport::vouch): the value
    /// and the handshake that produced it.
    pub(crate) fn into_parts(self) -> (T, HandshakeId) {
        (self.value, self.handshake)
    }

    /// Borrow the value **without** any check that the claim is true.
    ///
    /// For decisions that are safe on an unproven claim — rejecting a peer
    /// that is not on an allow-list, choosing a per-peer PSK whose mismatch
    /// fails the handshake, logging. Do not act on it as the peer's
    /// authenticated identity or data until the peer is proven: through
    /// [`Transport::vouch`](super::Transport::vouch), or, on the
    /// [`PendingTransport::into_unverified`](super::PendingTransport::into_unverified)
    /// path, once a record from the peer has opened under the transport's
    /// receive key.
    pub fn unverified(&self) -> &T {
        &self.value
    }

    /// Take the value **without** any check that the claim is true. See
    /// [`unverified`](Self::unverified).
    pub fn into_unverified(self) -> T {
        self.value
    }
}

impl<T: Clone> Clone for Claimed<T> {
    fn clone(&self) -> Self {
        Self {
            value: self.value.clone(),
            handshake: self.handshake,
        }
    }
}

impl<T: Copy> Copy for Claimed<T> {}

impl<T: fmt::Debug> fmt::Debug for Claimed<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Claimed")
            .field("unverified", &self.value)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fresh_ids_are_distinct_and_never_none() {
        let a = HandshakeId::fresh();
        let b = HandshakeId::fresh();
        assert!(a != b);
        assert!(a != HandshakeId::NONE && b != HandshakeId::NONE);
    }

    #[test]
    fn debug_labels_the_claim() {
        let c = Claimed::new([1u8, 2], HandshakeId::fresh());
        assert_eq!(format!("{c:?}"), "Claimed { unverified: [1, 2] }");
        let copy = c;
        assert_eq!(copy.unverified(), &[1, 2]);
        assert_eq!(c.into_unverified(), [1, 2]);
    }
}
