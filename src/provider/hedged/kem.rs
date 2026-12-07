//! [`HedgedKem`]: a KEM provider that tells its [`Hedged`] generator which
//! key each coin is for.

use std::fmt;
use std::sync::Arc;

use super::{ENCAPSULATION, EPHEMERAL_KEY, Hedged, Link, STATIC_KEY, bind_step, lock};
use crate::curve::{Curve, KemCurve};
use crate::provider::{CryptoKeyProvider, KemProvider};

/// A KEM provider that tells a [`Hedged`] generator which key each coin
/// is for.
///
/// It wraps a [`KemProvider`] built around the `Hedged` generator it was
/// given, and forwards every operation to it with the same draws. Before
/// it forwards an encapsulation it tells the generator which key the coin
/// is for; before an ephemeral key generation, that it is one. The
/// generator mixes that into the block. Each binding also includes the
/// one before it:
///
/// ```text
/// binding = SHA-512("hiss/hedged/v1/bind" ‖ previous binding ‖ purpose
///                   ‖ len ‖ parameter set ‖ len ‖ recipient key)
/// ```
///
/// # What it adds
///
/// If the generator's whole state repeats, a coin that is computed again
/// is only ever the coin of an encapsulation to the same recipient key,
/// after the same recipient keys before it. A party that was sent a coin
/// in an earlier session of its own does not thereby hold a coin
/// encapsulated to another key. Both sentences are about encapsulations
/// made through this provider, are measured with `EphemeralOnly` as the
/// inner provider, and with [`SharedKem`](crate::provider::SharedKem)
/// either around `EphemeralOnly` inside this provider or around this
/// provider, and are not established for another inner provider; the
/// second needs the seed to be secret.
///
/// One consequence is measured, on pqIKpsk1, by tests in this crate, in
/// two cases. In the first, a holder of the pre-shared key was sent a
/// responder's coin in a session of its own, the responder's whole state
/// repeated, and that party then claimed another party's static key,
/// using the coin where that key's holder would decapsulate. Over
/// [`Hedged`] alone the responder confirmed it as that other party. With
/// this provider the coin was not the one the responder used: the party
/// did not read the responder's answer, and nothing was confirmed. The
/// second is its mirror: an initiator's whole state repeated, and the
/// earlier responder that [`Hedged`] alone let answer it as another
/// responder did not read the first message when the initiator used this
/// provider. That is two cases on one pattern, and it is what this type
/// adds. The construction has not been reviewed.
///
/// # What it needs
///
/// The inner provider must draw the coin of an encapsulation from the
/// linked generator during the `encapsulate` call that performs it, and
/// the seed of an ephemeral key during the `generate_ephemeral_key` call,
/// and use those bytes for that operation only. An `encapsulate` call
/// must make no other encapsulation: what is drawn during it is bound to
/// the key it was given. This is more than [`KemProvider`]'s contract
/// asks. `EphemeralOnly` does, and `SharedKem` over it.
///
/// After each encapsulation and each ephemeral key generation this
/// provider checks how many bytes were drawn from the linked generator
/// during the call: at least 32 for an encapsulation, at least the key's
/// seed size for an ephemeral key. If fewer were, the result is discarded
/// and the call fails with [`HedgedKemError::NotBound`], which a
/// handshake reports as `HandshakeError::Crypto`. The check catches a
/// provider that does not use the generator. It cannot tell whether the
/// bytes drawn became the coin: a provider that draws ahead of its needs
/// passes it and is not bound. A `HedgedKem` wrapped around another
/// `HedgedKem` built on the same generator always fails this check.
///
/// Do not share the linked generator across threads: a draw another
/// thread makes from it while one of this provider's calls is in flight
/// is taken for part of that call. What is drawn through
/// [`get_ref`](Self::get_ref) or [`get_mut`](Self::get_mut) is hedged and
/// not bound to a key, and so is a coin an inner provider draws inside
/// any other call, such as a self-check during a static key generation.
///
/// # What this does not do
///
/// It does not protect a party whose whole state repeats. Such a party
/// recomputes the same secrets from the same inputs, and the keys of a
/// session depend on the secrets (the coins, the ephemeral keys, the
/// pre-shared key), not on the payloads or on the rest of the transcript.
/// So whatever its earlier keys protected can be exposed or accepted
/// again, with this provider as without it, and hiss offers no protection
/// for a party in that state. The only thing that helps is an input that
/// the repeat does not repeat: system randomness that really differs, or
/// a context from outside the repeated state, public or impossible to
/// guess and never a secret that can be guessed
/// ([`Hedged::with_context`]). See [`docs/pqnoise.md`][pqnoise],
/// "Randomness: a state that repeats".
///
/// # With `SharedKem`
///
/// [`SharedKem`](crate::provider::SharedKem) may sit inside this provider,
/// around `EphemeralOnly`, or around this provider. Both placements are
/// measured, and no preference between them is stated.
///
/// ```
/// use hiss::noise::{Blake2b, ChaChaPoly, MlKem768};
/// use hiss::provider::{EphemeralOnly, Hedged, HedgedKem, HedgedSeed, SharedKem};
/// # use hiss::provider::{ProviderExt, SharedKemStatic};
/// use hiss::rand_core::UnwrapErr;
/// # use hiss::rand_core::TryRng;
/// use rand::rngs::SysRng;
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
/// # let mut bytes = [0u8; HedgedSeed::SIZE];
/// # SysRng.try_fill_bytes(&mut bytes)?;
/// # let seed = HedgedSeed::from_bytes(&bytes)?;
/// # let server =
/// #     SharedKemStatic::new(EphemeralOnly::new(rand::rng()).generate::<MlKem768>()?);
/// // `seed`: the device's HedgedSeed, loaded from its storage. `server`: the
/// // SharedKemStatic that holds the responder's static key.
/// let inside = HedgedKem::new(Hedged::new(&seed, UnwrapErr(SysRng)), |g| {
///     SharedKem::new(EphemeralOnly::new(g))
/// });
/// let around = SharedKem::new(HedgedKem::new(
///     Hedged::new(&seed, UnwrapErr(SysRng)),
///     EphemeralOnly::new,
/// ));
/// let _one = PqIK::responder(inside, b"example-protocol/1", server.handle())?;
/// let _other = PqIK::responder(around, b"example-protocol/1", server.handle())?;
/// # Ok(())
/// # }
/// ```
///
/// # Errors
///
/// Under this wrapper the source of `HandshakeError::Crypto` is a
/// [`HedgedKemError`], not the inner provider's error. Reach that one by
/// downcasting the source to `HedgedKemError<E>` and matching
/// [`Provider`](HedgedKemError::Provider), or through the source's own
/// `source()`.
///
/// Not `Clone`. KEM only: for the classical curves use the generator
/// directly. It implements the synchronous provider traits, which are the
/// ones a PQNoise handshake asks for.
///
/// [pqnoise]: https://github.com/primetype/hiss/blob/main/docs/pqnoise.md
pub struct HedgedKem<P> {
    inner: P,
    /// The register shared with the linked generator.
    link: Link,
    /// The binding of the last call that succeeded; 64 zero bytes at first.
    chain: [u8; 64],
}

impl<P> HedgedKem<P> {
    /// Links `hedged` to this wrapper, then builds the inner provider
    /// around it: `HedgedKem::new(hedged, EphemeralOnly::new)`.
    pub fn new<E>(mut hedged: Hedged<E>, build: impl FnOnce(Hedged<E>) -> P) -> Self {
        // A new register, which replaces any link the generator carries: a
        // generator is linked to the last wrapper it was given to.
        let link = Link::default();
        hedged.link = Some(Arc::clone(&link));
        Self {
            inner: build(hedged),
            link,
            chain: [0u8; 64],
        }
    }

    /// The inner provider. What is drawn through it directly is hedged
    /// and not bound.
    pub fn get_ref(&self) -> &P {
        &self.inner
    }

    /// The inner provider, mutably. What is drawn through it directly is
    /// hedged and not bound.
    pub fn get_mut(&mut self) -> &mut P {
        &mut self.inner
    }

    /// Runs `call` on the inner provider with the register armed for
    /// `purpose` and `binding`, then checks that at least `min` bytes were
    /// drawn from the linked generator during it. The chain advances only
    /// when the call succeeds and passes the check; otherwise its result
    /// is discarded.
    fn bound<T, X>(
        &mut self,
        purpose: u8,
        binding: [u8; 64],
        min: u64,
        call: impl FnOnce(&mut P) -> Result<T, X>,
    ) -> Result<T, HedgedKemError<X>> {
        {
            let mut register = lock(&self.link);
            register.armed = Some((purpose, binding));
            register.drawn = 0;
            register.overrun = false;
        } // released before the inner call
        let armed = Armed(&self.link);
        let result = call(&mut self.inner);
        let (drawn, overrun) = {
            let register = lock(&self.link);
            (register.drawn, register.overrun)
        };
        drop(armed);
        let value = result.map_err(HedgedKemError::Provider)?;
        if overrun || drawn < min {
            return Err(HedgedKemError::NotBound);
        }
        self.chain = binding;
        Ok(value)
    }

    /// The register, for a test that poisons its lock.
    #[cfg(test)]
    pub(super) fn register_for_test(&self) -> &Link {
        &self.link
    }
}

/// Clears the register when the wrapped call returns or unwinds.
struct Armed<'a>(&'a Link);

impl Drop for Armed<'_> {
    fn drop(&mut self) {
        let mut register = lock(self.0);
        register.armed = None;
        register.drawn = 0;
        register.overrun = false;
    }
}

impl<C, P> CryptoKeyProvider<C> for HedgedKem<P>
where
    C: KemCurve,
    C::PublicKey: AsRef<[u8]>,
    P: KemProvider<C>,
{
    type Error = HedgedKemError<<P as CryptoKeyProvider<C>>::Error>;
    type PrivateKey = <P as CryptoKeyProvider<C>>::PrivateKey;

    /// The inner provider's public key; draws nothing.
    fn public_key(&self, key: &Self::PrivateKey) -> Result<C::PublicKey, Self::Error> {
        self.inner.public_key(key).map_err(HedgedKemError::Provider)
    }

    /// The inner provider's static key, its blocks bound to a key
    /// generation. No minimum is checked.
    fn generate_static_key(&mut self) -> Result<Self::PrivateKey, Self::Error> {
        let binding = bind_step(&self.chain, STATIC_KEY, C::NAME, &[]);
        self.bound(STATIC_KEY, binding, 0, |inner| inner.generate_static_key())
    }

    /// The inner provider's ephemeral key, its blocks bound to an ephemeral
    /// key generation; at least the key's seed size must be drawn.
    fn generate_ephemeral_key(&mut self) -> Result<Self::PrivateKey, Self::Error> {
        let binding = bind_step(&self.chain, EPHEMERAL_KEY, C::NAME, &[]);
        let min = u64::try_from(<C as Curve>::PRIVATE_KEY_SIZE).unwrap_or(u64::MAX);
        self.bound(EPHEMERAL_KEY, binding, min, |inner| {
            inner.generate_ephemeral_key()
        })
    }
}

impl<C, P> KemProvider<C> for HedgedKem<P>
where
    C: KemCurve,
    C::PublicKey: AsRef<[u8]>,
    P: KemProvider<C>,
{
    /// The inner provider's encapsulation, its blocks bound to `peer`; at
    /// least 32 bytes must be drawn.
    fn encapsulate(
        &mut self,
        peer: &C::PublicKey,
    ) -> Result<(C::Ciphertext, C::SharedSecret), Self::Error> {
        let binding = bind_step(&self.chain, ENCAPSULATION, C::NAME, peer.as_ref());
        self.bound(ENCAPSULATION, binding, 32, |inner| inner.encapsulate(peer))
    }

    /// The inner provider's decapsulation; draws nothing.
    fn decapsulate(
        &self,
        key: &Self::PrivateKey,
        ciphertext: &C::Ciphertext,
    ) -> Result<C::SharedSecret, Self::Error> {
        self.inner
            .decapsulate(key, ciphertext)
            .map_err(HedgedKemError::Provider)
    }
}

impl<P> fmt::Debug for HedgedKem<P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HedgedKem").finish_non_exhaustive()
    }
}

/// The error of a [`HedgedKem`] call.
#[derive(Debug)]
#[non_exhaustive]
pub enum HedgedKemError<E> {
    /// The inner provider failed. Its error is the `source`.
    Provider(E),
    /// Fewer bytes than the operation needs were drawn from the linked
    /// generator during the call (or more than 2^32 - 1, which no
    /// provider hiss knows does), so the result was not bound. It was
    /// discarded.
    NotBound,
}

impl<E> fmt::Display for HedgedKemError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Provider(_) => f.write_str("the provider inside HedgedKem failed"),
            Self::NotBound => f.write_str(
                "the provider inside HedgedKem did not draw what the call needs from its \
                 hedged generator; the result was discarded",
            ),
        }
    }
}

impl<E: std::error::Error + 'static> std::error::Error for HedgedKemError<E> {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Provider(e) => Some(e),
            Self::NotBound => None,
        }
    }
}
