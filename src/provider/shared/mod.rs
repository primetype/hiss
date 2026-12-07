//! [`SharedKem`]: a [`KemProvider`] wrapper whose handshakes share one static
//! key through a handle instead of each holding a copy of it.

mod not_clone;
#[cfg(test)]
mod tests;

use std::fmt;
use std::sync::Arc;

use crate::curve::KemCurve;
use crate::provider::{CryptoKeyProvider, KemProvider, SecretKey};

// ── The provider ────────────────────────────────────────────────

/// A [`KemProvider`] that shares one static key between handshakes: each
/// handshake holds a handle to the key instead of a copy of it.
///
/// Wraps any `KemProvider` — [`EphemeralOnly`](crate::provider::EphemeralOnly)
/// or another backend — for every [`KemCurve`] it supports (ML-KEM-768 and
/// ML-KEM-1024), and delegates every operation to it: the same key
/// generation, the same randomness draws, the same encapsulation and
/// decapsulation, the same errors. Under the same randomness a handshake over
/// `SharedKem` writes the same bytes and reaches the same session id as one
/// over the inner provider.
///
/// Its [`PrivateKey`](CryptoKeyProvider::PrivateKey) is a [`SharedKemKey`]:
/// a handle to a [`SharedKemStatic`]'s key for the static, and an owned key
/// for an ephemeral, which stays single-use and is dropped by its handshake
/// exactly as before. Keep one `SharedKemStatic` for your static key and give each
/// handshake [`SharedKemStatic::handle`] where you would otherwise pass a
/// [`duplicate`](crate::curve::mlkem::MlKem768PrivateKey::duplicate).
///
/// # The static key's lifetime
///
/// * **The static is wiped once, when the last handle goes.** A
///   `SharedKemStatic` and every handle made from it share one key. Dropping
///   one of them, or a handshake that holds one, drops only that holder. The
///   key itself is dropped exactly once, when the last holder is dropped, on
///   whichever thread drops it. `SharedKem` wipes nothing itself: wiping is
///   the key's own drop. For `hiss`'s ML-KEM keys that drop wipes the seed and
///   the expanded decapsulation key (see [`crate::curve::mlkem`],
///   "Zeroization"); a key from another provider wipes what its own `Drop`
///   wipes.
/// * **A retired key stays in memory until every unfinished handshake that
///   holds it completes or is dropped.** A key is retired once every
///   `SharedKemStatic` for it is dropped and you hold no handle yourself:
///   [`into_shared`](SharedKemKey::into_shared) turns any handle you hold back
///   into an owner, so an owner can be made from a handle
///   (`handle().into_shared()`), and each one is one more holder. Retiring
///   does not remove the key from memory, and does not stop it being used:
///   the handshakes that hold it still decapsulate with it and can complete.
///   A handshake keeps its handle until it completes (the state becomes a
///   `Transport`, a `PendingTransport` or a one-way half), fails or is
///   dropped, not until its last use of the key: a pqIK or pqIKpsk1
///   responder until it writes message 2, a mid-state parked between
///   `read_message_1_intro` and `complete` included, though its one use of
///   the static is in the intro; a pqXX responder from message 2 until it
///   writes message 4; an initiator from the call that takes its static
///   until its handshake completes: a pqIK, pqIKpsk1 or pqXX initiator until
///   it reads the last message, whose `skem` it decapsulates with that
///   static, and a pqIX or pqKX initiator until it writes message 3, one step
///   after the read that uses the static. A dial that is never answered
///   therefore keeps the key until you drop it. An owner, handle or
///   handshake that is never dropped (`mem::forget`, a `static`, a process
///   that ends by `process::exit` or an abort) keeps the key unwiped, as
///   for any `hiss` key that is never dropped.
/// * **The handle is deliberately not `Clone`.** Every new holder of the
///   static is a call to [`SharedKemStatic::handle`] that you can see in your
///   code; nothing — a `Clone` bound, a derive, a `.clone()` — can add a
///   holder, and so extend a retired key's life, unseen. That holds whatever
///   the inner key type is, `Clone` or not. An owned ephemeral could not be
///   cloned without copying its secret. `SharedKemStatic` is not `Clone`
///   either.
///
/// # What it does not do
///
/// * It has no method that returns the key or a reference to it, and its
///   `Debug` prints no key material. That is not a barrier around the key:
///   the inner provider is handed `&K` for `public_key` and `decapsulate`,
///   and a handle is typed by the key, not by the provider, so any
///   `KemProvider` whose private key is `K`, one of your own included, can be
///   wrapped and reach the key behind a handle, and through it whatever `K`
///   itself offers (for `hiss`'s ML-KEM keys,
///   [`to_seed`](crate::curve::mlkem::MlKem768PrivateKey::to_seed) and
///   [`duplicate`](crate::curve::mlkem::MlKem768PrivateKey::duplicate), which
///   makes a second copy with a life of its own). To persist a key, read
///   `to_seed` before you hand the key to [`SharedKemStatic::new`], or
///   generate it with the inner provider rather than through `SharedKem`.
/// * It does not tell you which holder was the last: there is no handle
///   count and no observer for the wipe.
/// * It does not change what a handshake proves, or anything on the wire.
/// * It removes the per-handshake copy of the static private key, not the
///   public keys a handshake holds: its own static's public half is still
///   cloned into each handshake.
/// * It is KEM-only: it does not implement the Diffie–Hellman or signing
///   traits.
/// * It keeps nothing beyond the process and is not a key store.
/// * Two `SharedKemStatic`s made from a key and its `duplicate` are two
///   copies: retiring one does not retire the other.
///
/// # Threads
///
/// `SharedKemStatic<K>` and `SharedKemKey<K>` are `Send` and `Sync` when `K`
/// is `Send + Sync`, as `hiss`'s ML-KEM keys are: create handles on any thread
/// from a `&SharedKemStatic`, run and complete handshakes on any thread, and
/// let several of them decapsulate with the one key at once (the key is used
/// through `&` only). `SharedKem<P>` is `Send` or `Sync` when `P` is (for
/// `EphemeralOnly`, when its RNG is); each handshake still owns its provider.
/// It is `Clone` when `P` is, and cloning it clones `P`: for `EphemeralOnly`,
/// its RNG state, as `EphemeralOnly`'s own `Clone` does.
/// `SharedKem` requires the inner key type to be `Sync`, so that a handle can
/// be `Send`; an inner provider whose key is not `Sync` gets no `SharedKem`
/// impl.
///
/// # Example
///
/// ```
/// use hiss::noise::{Blake2b, ChaChaPoly, HandshakeError, MlKem768};
/// use hiss::provider::{EphemeralOnly, ProviderExt, SharedKem, SharedKemStatic};
///
/// hiss::noise! {
///     pub PqIK as "pqIK"<MlKem768, ChaChaPoly, Blake2b> {
///         <- s
///         ...
///         -> skem, e, s
///         <- ekem, skem
///     }
/// }
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// // Once, at start-up: the server's static, one copy for every handshake.
/// let key = EphemeralOnly::new(rand::rng()).generate::<MlKem768>()?;
/// let server_pub = key.public_key().clone();
/// let server = SharedKemStatic::new(key);
///
/// // A client, with a static of its own.
/// let client_key = EphemeralOnly::new(rand::rng()).generate::<MlKem768>()?;
/// let (m1, client) = PqIK::initiator(EphemeralOnly::new(rand::rng()), b"", server_pub)
///     .write_message_1(client_key)?;
///
/// // Per handshake: a provider of its own, and a handle to the static.
/// let responder =
///     PqIK::responder(SharedKem::new(EphemeralOnly::new(rand::rng())), b"", server.handle())?;
/// // A mid-state parked here holds the handle, not a copy of the key.
/// let (_claimed, mid) = responder.read_message_1_intro(&m1)?;
/// // `_claimed` is the client's static key, still a claim: compare it with
/// // the keys your trust policy expects before `complete()`. As written, this
/// // example accepts any client.
/// let (m2, pending) = mid.complete()?.write_message_2()?; // the handle is dropped here
/// let mut client = client.read_message_2(&m2)?;
///
/// let (mut wire, mut out) = ([0u8; 64], [0u8; 64]);
/// let n = client.send(b"hello", &mut wire)?;
/// let (m, _server_session) = pending
///     .confirm(&wire[..n], &mut out)
///     .map_err(HandshakeError::from)?;
/// assert_eq!(&out[..m], b"hello");
///
/// // Retiring the key: drop the owner. No handshake holds a handle any more,
/// // so the key is wiped now; otherwise it would be when the last one is
/// // dropped.
/// drop(server);
/// # Ok(())
/// # }
/// ```
#[derive(Clone)]
pub struct SharedKem<P> {
    inner: P,
}

impl<P> SharedKem<P> {
    /// Wrap `inner`, which performs every operation.
    pub fn new(inner: P) -> Self {
        Self { inner }
    }
}

impl<P> fmt::Debug for SharedKem<P> {
    /// Prints the type name only: nothing of the inner provider.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SharedKem").finish_non_exhaustive()
    }
}

impl<C, P> CryptoKeyProvider<C> for SharedKem<P>
where
    C: KemCurve,
    P: KemProvider<C>,
    <P as CryptoKeyProvider<C>>::PrivateKey: Sync,
{
    type Error = <P as CryptoKeyProvider<C>>::Error;
    type PrivateKey = SharedKemKey<<P as CryptoKeyProvider<C>>::PrivateKey>;

    /// The inner provider's public key for the key behind the handle.
    fn public_key(&self, key: &Self::PrivateKey) -> Result<C::PublicKey, Self::Error> {
        self.inner.public_key(key.key())
    }

    /// The inner provider's static key, moved into a new shared allocation
    /// and returned as a handle; [`SharedKemKey::into_shared`] turns it into
    /// its owner without allocating.
    fn generate_static_key(&mut self) -> Result<Self::PrivateKey, Self::Error> {
        let key = self.inner.generate_static_key()?;
        Ok(SharedKemKey {
            repr: Repr::Shared(Arc::new(key)),
        })
    }

    /// The inner provider's ephemeral key, owned by the returned key.
    fn generate_ephemeral_key(&mut self) -> Result<Self::PrivateKey, Self::Error> {
        let key = self.inner.generate_ephemeral_key()?;
        Ok(SharedKemKey {
            repr: Repr::Owned(key),
        })
    }
}

impl<C, P> KemProvider<C> for SharedKem<P>
where
    C: KemCurve,
    P: KemProvider<C>,
    <P as CryptoKeyProvider<C>>::PrivateKey: Sync,
{
    /// The inner provider's encapsulation, with the same randomness draws.
    fn encapsulate(
        &mut self,
        peer: &C::PublicKey,
    ) -> Result<(C::Ciphertext, C::SharedSecret), Self::Error> {
        self.inner.encapsulate(peer)
    }

    /// The inner provider's decapsulation, with the key behind the handle.
    fn decapsulate(
        &self,
        key: &Self::PrivateKey,
        ciphertext: &C::Ciphertext,
    ) -> Result<C::SharedSecret, Self::Error> {
        self.inner.decapsulate(key.key(), ciphertext)
    }
}

// ── The owner ───────────────────────────────────────────────────

/// The owner of a static key shared by [`SharedKem`] handshakes: one copy of
/// the key, in one shared allocation, from which [`handle`](Self::handle)
/// gives each handshake a handle.
///
/// The key is retired once every `SharedKemStatic` for it is dropped and you
/// hold no handle yourself, and it is wiped when its last holder, an owner
/// or a handle in an unfinished handshake or elsewhere, is dropped (see
/// [`SharedKem`], "The static key's lifetime"). Not `Clone`, like the handle: share it by
/// reference (it is `Sync` when `K` is `Send + Sync`), or put it in an `Arc`
/// of your own. An owner can also be made from a handle, with
/// [`SharedKemKey::into_shared`]; each owner is one more holder of the key.
pub struct SharedKemStatic<K> {
    key: Arc<K>,
}

impl<K> SharedKemStatic<K> {
    /// Take ownership of `key`, in a new shared allocation.
    ///
    /// The key is moved, not duplicated: nothing is drawn or recomputed, and
    /// for `hiss`'s ML-KEM keys, which keep their secret in a heap allocation
    /// of their own, the move copies two pointers and no key material. A key
    /// type that holds its secret bytes inline is copied by the move, and the
    /// image it leaves behind is not wiped.
    ///
    /// Read anything you need from the key first, its seed included: the
    /// owner has no method that returns the key.
    #[must_use = "dropping the owner at once wipes the key"]
    pub fn new(key: K) -> Self {
        Self { key: Arc::new(key) }
    }

    /// A handle to this key, for one handshake.
    ///
    /// Allocates nothing and copies no key material. The key stays in memory
    /// at least until the handle is dropped; a handshake drops it when it
    /// completes, fails or is dropped.
    #[must_use = "an unused handle keeps the key alive for nothing until it is dropped"]
    pub fn handle(&self) -> SharedKemKey<K> {
        SharedKemKey {
            repr: Repr::Shared(Arc::clone(&self.key)),
        }
    }
}

impl<K> fmt::Debug for SharedKemStatic<K> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("SharedKemStatic").finish_non_exhaustive()
    }
}

// ── The handle ──────────────────────────────────────────────────

/// [`SharedKem`]'s private key: a handle to a [`SharedKemStatic`]'s key, or a
/// key it owns (an ephemeral).
///
/// Deliberately **not `Clone`**: a new handle to a static comes only from
/// [`SharedKemStatic::handle`], and an owned ephemeral is single-use. Has no
/// method that returns the key: operations go through [`SharedKem`]'s
/// [`KemProvider`] impl, which hands the key to its inner provider, and
/// `Debug` prints no key material. Dropping a handle to a static
/// drops the key only if it was its last holder; dropping an owned key drops
/// it at once.
pub struct SharedKemKey<K> {
    repr: Repr<K>,
}

/// A static's handle, or an ephemeral's owned key.
enum Repr<K> {
    Shared(Arc<K>),
    Owned(K),
}

impl<K> SharedKemKey<K> {
    /// Turn this key into a [`SharedKemStatic`], which can make more handles.
    ///
    /// Meant for a static generated through [`SharedKem`]
    /// ([`ProviderExt::generate`](crate::provider::ProviderExt::generate) or
    /// [`generate_static_key`](CryptoKeyProvider::generate_static_key)), so
    /// that it can serve more than one handshake.
    ///
    /// Takes the key by value, so it adds no holder: a handle to a shared key
    /// becomes an owner of that key, without allocating; an owned key (an
    /// ephemeral) is moved into a new shared allocation, without copying key
    /// material for `hiss`'s ML-KEM keys. An owner made this way is one more
    /// holder of the key, like the one the handle came from.
    #[must_use = "dropping the owner at once drops its hold on the key"]
    pub fn into_shared(self) -> SharedKemStatic<K> {
        let key = match self.repr {
            Repr::Shared(key) => key,
            Repr::Owned(key) => Arc::new(key),
        };
        SharedKemStatic { key }
    }

    /// The key behind the handle, for the provider's operations only.
    fn key(&self) -> &K {
        match &self.repr {
            Repr::Shared(key) => key,
            Repr::Owned(key) => key,
        }
    }
}

impl<K> fmt::Debug for SharedKemKey<K> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("SharedKemKey").finish_non_exhaustive()
    }
}

impl<K: SecretKey> SecretKey for SharedKemKey<K> {
    type Curve = K::Curve;
}
