//! [`MlDsaSigner`]: software ML-DSA key generation and hedged signing.

#[cfg(test)]
mod tests;

use std::fmt;
use std::sync::Mutex;

use rand_core::CryptoRng;

use crate::curve::mldsa::{
    Error, MlDsa65, MlDsa65PrivateKey, MlDsa65PublicKey, MlDsa65Signature, MlDsa87,
    MlDsa87PrivateKey, MlDsa87PublicKey, MlDsa87Signature, MlDsaContext,
};
use crate::provider::{
    CryptoKeyProvider, CryptoKeyProviderAsync, SigningProvider, SigningProviderAsync,
};
use crate::zeroize::Wiped;

/// Length of every draw: a key's seed ξ, or a signature's `rnd`.
const DRAW: usize = 32;

/// Software ML-DSA: generates keys and signs, hedged, with a generator you
/// supply.
///
/// A provider of its own rather than part of
/// [`EphemeralOnly`](crate::provider::EphemeralOnly), because hedged signing
/// draws 32 bytes from the generator for every signature, behind `&self`: the
/// generator sits behind a lock, held only for that draw. Key generation draws
/// its seed through the same lock. So this type is not `Clone`, and it is
/// `Send` and `Sync` when the generator is `Send`.
///
/// If the generator panics during a draw, that call unwinds; every later call
/// on this signer that draws — signing and key generation, for either set,
/// sync or async — returns
/// [`Error::GeneratorPoisoned`](crate::curve::mldsa::Error::GeneratorPoisoned),
/// as does [`into_inner`](MlDsaSigner::into_inner), and the generator is not
/// called again. Reading a public key draws nothing and still works. The
/// signer never signs without drawing.
///
/// A key from this signer is not bound to the domain named when it was
/// generated: `generate::<MlDsa87<Release>>()` returns a key that signs under
/// any domain.
///
/// The randomness of a signature is the 32 bytes this signer draws from your
/// generator: a generator that returns the same bytes twice yields the same
/// signature for the same message.
///
/// A provider with more than one signature scheme cannot infer which one a
/// bare `signer.sign(&key, message)` means. Name it —
/// `SigningProvider::<MlDsa87<Release>>::sign(&signer, &key, message)` — or
/// write the code against `P: SigningProvider<C>`.
///
/// It implements [`CryptoKeyProvider`] and [`SigningProvider`], and their
/// async mirrors, for [`MlDsa87<D>`](crate::curve::mldsa::MlDsa87) and
/// [`MlDsa65<D>`](crate::curve::mldsa::MlDsa65) under every domain `D`.
/// Verification is a method of the public key
/// ([`MlDsa87PublicKey::verify`](crate::curve::mldsa::MlDsa87PublicKey::verify))
/// and needs no provider. It is not a handshake provider: the Noise handshake
/// never signs, and nothing in [`noise`](mod@crate::noise) takes this type.
/// The generator is the caller's; `hiss` has no entropy source of its own.
///
/// ```
/// use hiss::curve::mldsa::{MlDsa87, MlDsa87Signature};
/// use hiss::provider::{MlDsaSigner, ProviderExt, SigningProvider};
///
/// hiss::mldsa_context! {
///     /// Signatures over release manifests.
///     pub struct Release = b"example.org/release/v1";
/// }
/// type Scheme = MlDsa87<Release>;
///
/// let mut signer = MlDsaSigner::new(rand::rng());
/// let key = signer.generate::<Scheme>()?;
/// let public = key.public_key().clone();
///
/// let signature = SigningProvider::<Scheme>::sign(&signer, &key, b"manifest bytes")?;
/// let wire: &[u8; 4627] = signature.as_bytes();
///
/// // The verifier: the signature from bytes, under the same domain.
/// let received = MlDsa87Signature::<Release>::from_bytes(wire)?;
/// assert!(public.verify(&received, b"manifest bytes"));
/// # Ok::<(), hiss::curve::mldsa::Error>(())
/// ```
///
/// Code that should not care where the key lives is written once against the
/// trait, and then `p.sign(key, message)` needs no annotation:
///
/// ```
/// # use hiss::curve::mldsa::{MlDsa87, MlDsa87Signature};
/// # use hiss::provider::SigningProvider;
/// # hiss::mldsa_context! { pub struct Release = b"example.org/release/v1"; }
/// # type Scheme = MlDsa87<Release>;
/// fn publish<P: SigningProvider<Scheme>>(
///     p: &P,
///     key: &P::PrivateKey,
///     manifest: &[u8],
/// ) -> Result<MlDsa87Signature<Release>, P::Error> {
///     p.sign(key, manifest)
/// }
/// ```
///
/// ML-DSA-65 is the same code with `MlDsa65<Release>`,
/// `MlDsa65Signature<Release>` and 3309; ML-DSA-87 is the recommended set.
pub struct MlDsaSigner<R> {
    rng: Mutex<R>,
}

impl<R: CryptoRng> MlDsaSigner<R> {
    /// Construct the signer around a caller-supplied CSPRNG.
    pub fn new(rng: R) -> Self {
        Self {
            rng: Mutex::new(rng),
        }
    }

    /// The generator back.
    ///
    /// # Errors
    ///
    /// [`Error::GeneratorPoisoned`] if the generator panicked during an
    /// earlier draw on this signer.
    pub fn into_inner(self) -> Result<R, Error> {
        self.rng.into_inner().map_err(|_| Error::GeneratorPoisoned)
    }

    /// Fill `out` from the generator, through the lock, held for this fill
    /// only. Every draw — a key's seed, a signature's `rnd` — comes here, so
    /// a panic in the generator poisons the lock whichever draw it happens
    /// in. `out` is a buffer of the caller's frame, wiped there.
    fn draw(&self, out: &mut [u8; DRAW]) -> Result<(), Error> {
        let mut rng = self.rng.lock().map_err(|_| Error::GeneratorPoisoned)?;
        rng.fill_bytes(out);
        Ok(())
    }
}

impl<R> fmt::Debug for MlDsaSigner<R> {
    /// Prints the type name only: nothing of the generator.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MlDsaSigner").finish_non_exhaustive()
    }
}

/// Key generation for one set: draw the seed through the lock, then build and
/// check the key after the lock is released. The seed buffer is wiped when
/// this returns or unwinds.
fn generate_with<R: CryptoRng, K>(
    signer: &MlDsaSigner<R>,
    from_seed: impl FnOnce(&[u8; DRAW]) -> Result<K, Error>,
) -> Result<K, Error> {
    let mut seed = Wiped::new([0u8; DRAW]);
    signer.draw(&mut seed)?;
    from_seed(&seed)
}

/// Draw a signature's `rnd` through the lock, then sign after the lock is
/// released. The `rnd` buffer is wiped when this returns or unwinds.
fn sign_with<R: CryptoRng, S>(
    signer: &MlDsaSigner<R>,
    sign: impl FnOnce(&[u8; DRAW]) -> Result<S, Error>,
) -> Result<S, Error> {
    let mut rnd = Wiped::new([0u8; DRAW]);
    signer.draw(&mut rnd)?;
    sign(&rnd)
}

macro_rules! mldsa_signer {
    ($marker:ident, $private:ident, $public:ident, $signature:ident) => {
        impl<D: MlDsaContext, R: CryptoRng> CryptoKeyProvider<$marker<D>> for MlDsaSigner<R> {
            type Error = Error;
            type PrivateKey = $private;

            fn public_key(&self, key: &$private) -> Result<$public, Error> {
                Ok(key.public_key().clone())
            }

            /// Draws the 32-byte seed through the lock and runs the pairwise
            /// consistency test.
            fn generate_static_key(&mut self) -> Result<$private, Error> {
                generate_with(self, $private::from_seed)
            }

            /// The same as
            /// [`generate_static_key`](Self::generate_static_key): a
            /// signature key has no ephemeral role.
            fn generate_ephemeral_key(&mut self) -> Result<$private, Error> {
                generate_with(self, $private::from_seed)
            }
        }

        impl<D: MlDsaContext, R: CryptoRng + Send> CryptoKeyProviderAsync<$marker<D>>
            for MlDsaSigner<R>
        {
            async fn generate_static_key_async(&mut self) -> Result<$private, Error> {
                generate_with(self, $private::from_seed)
            }

            async fn generate_ephemeral_key_async(&mut self) -> Result<$private, Error> {
                generate_with(self, $private::from_seed)
            }
        }

        impl<D: MlDsaContext, R: CryptoRng> SigningProvider<$marker<D>> for MlDsaSigner<R> {
            /// Hedged: draws 32 bytes through the lock for this signature.
            fn sign(&self, key: &$private, message: &[u8]) -> Result<$signature<D>, Error> {
                sign_with(self, |rnd| key.sign_under::<D>(message, rnd))
            }
        }

        impl<D: MlDsaContext, R: CryptoRng + Send> SigningProviderAsync<$marker<D>>
            for MlDsaSigner<R>
        {
            async fn sign_async(
                &self,
                key: &$private,
                message: &[u8],
            ) -> Result<$signature<D>, Error> {
                sign_with(self, |rnd| key.sign_under::<D>(message, rnd))
            }
        }
    };
}

mldsa_signer!(
    MlDsa87,
    MlDsa87PrivateKey,
    MlDsa87PublicKey,
    MlDsa87Signature
);
mldsa_signer!(
    MlDsa65,
    MlDsa65PrivateKey,
    MlDsa65PublicKey,
    MlDsa65Signature
);
