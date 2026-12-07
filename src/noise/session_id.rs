//! Session identity — unique identifier for a Noise session.
//!
//! Every completed Noise handshake yields a [`SessionId`]: exactly the
//! Noise handshake hash `h` after the final handshake message (Noise §5.2),
//! with no further derivation. Both peers in the same session produce the
//! same identifier, so it can be compared out-of-band to confirm that no
//! man-in-the-middle is present, or used as channel binding.
//!
//! This type carries the raw identifier bytes only. Any human-facing
//! representation (verbal phrase, visual glyph, short authentication
//! string) is the responsibility of the consuming application.

use std::fmt;

/// Unique identifier for a Noise session: the Noise handshake hash.
///
/// Exactly the handshake hash `h` after the final handshake message (Noise
/// §5.2): [`Hash::HASH_LEN`](crate::noise::Hash::HASH_LEN) bytes, the value
/// `snow` returns from `get_handshake_hash()`, pinned by the replays of the
/// `snow`, cacophony and PQNoise test vectors. Public, the same on both
/// peers, usable as channel binding.
///
/// # Equality is not constant-time
///
/// The derived [`PartialEq`]/[`Eq`] compare the raw bytes with the
/// standard slice comparison, which short-circuits on the first
/// differing byte and is therefore **not** constant-time. This is
/// acceptable because a `SessionId` is a **public** channel-binding
/// value: it is meant to be compared out-of-band — e.g. as a
/// short-authentication-string check between peers — and carries no
/// secret material. Do **not** use this type (or its equality) to
/// compare secrets; reach for a constant-time comparison there instead.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct SessionId(Box<[u8]>);

impl SessionId {
    /// The raw bytes of this session identifier.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl AsRef<[u8]> for SessionId {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl From<Vec<u8>> for SessionId {
    fn from(bytes: Vec<u8>) -> Self {
        Self(bytes.into_boxed_slice())
    }
}

/// Renders the session id as lowercase hex.
impl fmt::Display for SessionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&hex::encode(&self.0))
    }
}

impl fmt::Debug for SessionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_through_bytes() {
        let bytes = vec![0xab, 0xcd, 0xef];
        let id = SessionId::from(bytes.clone());
        assert_eq!(id.as_bytes(), bytes.as_slice());
        assert_eq!(id.as_ref(), bytes.as_slice());
    }

    #[test]
    fn equal_ids_compare_equal() {
        let a = SessionId::from(vec![1, 2, 3, 4]);
        let b = SessionId::from(vec![1, 2, 3, 4]);
        let c = SessionId::from(vec![1, 2, 3, 5]);
        assert_eq!(a, b);
        assert_ne!(a, c);
    }

    #[test]
    fn display_is_hex() {
        let id = SessionId::from(vec![0xab, 0xcd, 0xef]);
        assert_eq!(id.to_string(), "abcdef");
    }
}
