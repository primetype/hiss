//! [`Hedged`], [`HedgedSeed`] and [`HedgedKem`]: opt-in hardening of the
//! randomness a provider draws, by mixing a seed the device keeps into every
//! block of a fresh source.

mod kem;
mod not_clone;
#[cfg(test)]
mod tests;

pub use kem::{HedgedKem, HedgedKemError};

use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use cryptoxide::hashing::sha2::Sha512;
use cryptoxide::hmac;
use rand_core::{TryCryptoRng, TryRng};

use crate::zeroize::{WipeInPlace, Wiped, zeroize_bytes};

// ── The derivation ──────────────────────────────────────────────

/// The label every block's `info` opens with.
const LABEL: &[u8; 14] = b"hiss/hedged/v1";
/// The label of the context digest.
const CONTEXT_LABEL: &[u8] = b"hiss/hedged/v1/context";
/// The label of each step of the binding chain.
const BIND_LABEL: &[u8] = b"hiss/hedged/v1/bind";

/// Output bytes of one block; also the bytes read from the source for it.
const BLOCK: usize = 32;

/// The purpose byte of a block drawn while no wrapped call is in flight.
const UNBOUND: u8 = 0;
/// The purpose byte of the blocks drawn during a wrapped `encapsulate`.
const ENCAPSULATION: u8 = 1;
/// The purpose byte of the blocks drawn during a wrapped ephemeral key
/// generation.
const EPHEMERAL_KEY: u8 = 2;
/// The purpose byte of the blocks drawn during a wrapped static key
/// generation.
const STATIC_KEY: u8 = 3;

/// HKDF-SHA-512 (RFC 5869) reduced to its first output block: Extract with
/// `salt` as the HMAC key and `ikm` as the message, then
/// `T(1) = HMAC(prk, info ‖ 0x01)` into `okm`. `info` is given in parts,
/// concatenated in order.
///
/// The extracted key is built in a buffer this function owns and wipes on
/// return. The keyed HMAC states and the temporaries through which
/// `cryptoxide` returns each output are not wiped.
fn hkdf_first_block(salt: &[u8], ikm: &[u8], info: &[&[u8]], okm: &mut [u8; 64]) {
    let mut prk = Wiped::new([0u8; 64]);
    let mut extract = hmac::Context::<Sha512>::new(salt);
    extract.update(ikm);
    extract.finalize_at(&mut prk[..]);
    let mut expand = hmac::Context::<Sha512>::new(&prk[..]);
    for part in info {
        expand.update(part);
    }
    expand.update(&[0x01]);
    expand.finalize_at(okm);
}

/// SHA-512 over `parts`, concatenated.
fn sha512(parts: &[&[u8]]) -> [u8; 64] {
    let mut ctx = Sha512::new();
    for part in parts {
        ctx.update_mut(part);
    }
    ctx.finalize()
}

/// One step of the binding chain: the digest of the previous binding, the
/// purpose, the parameter set's name and the recipient key's bytes (empty
/// for a key generation), each length fixed or prefixed.
fn bind_step(previous: &[u8; 64], purpose: u8, name: &str, key: &[u8]) -> [u8; 64] {
    let name_len =
        u8::try_from(name.len()).expect("a parameter-set name is shorter than 256 bytes");
    let key_len = u32::try_from(key.len()).expect("a recipient key is shorter than 4 GiB");
    sha512(&[
        BIND_LABEL,
        previous,
        &[purpose],
        &[name_len],
        name.as_bytes(),
        &key_len.to_be_bytes(),
        key,
    ])
}

// ── The process-wide block counter ──────────────────────────────

/// The block counter in the form used where the target has no 64-bit
/// atomics: a lock around a public integer, taken for the increment only,
/// recovering from poisoning. Compiled under `cfg(test)` as well, so that a
/// test can count on an instance of its own.
#[cfg(any(test, not(target_has_atomic = "64")))]
struct LockedCounter(Mutex<u64>);

#[cfg(any(test, not(target_has_atomic = "64")))]
impl LockedCounter {
    const fn new(start: u64) -> Self {
        Self(Mutex::new(start))
    }

    /// The current value, and the counter moved one on. Wraps at 2^64 only.
    fn next(&self) -> u64 {
        let mut value = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let n = *value;
        *value = n.wrapping_add(1);
        n
    }
}

/// One counter per process (and per copy of this crate linked into it),
/// 64 bits on every target.
#[cfg(target_has_atomic = "64")]
static BLOCKS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

#[cfg(not(target_has_atomic = "64"))]
static BLOCKS: LockedCounter = LockedCounter::new(0);

/// The next value of the process-wide block counter.
fn next_block() -> u64 {
    #[cfg(target_has_atomic = "64")]
    {
        BLOCKS.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    }
    #[cfg(not(target_has_atomic = "64"))]
    {
        BLOCKS.next()
    }
}

// ── The register a wrapper shares with its generator ────────────

/// What the blocks drawn during a wrapped call are bound to. Public values
/// only: a purpose byte, a digest of public keys, a byte count.
#[derive(Default)]
struct Register {
    /// The purpose and binding of the call in flight, if one is.
    armed: Option<(u8, [u8; 64])>,
    /// Output bytes drawn from the linked generator during that call.
    drawn: u64,
    /// Set when a block's offset did not fit its four bytes.
    overrun: bool,
}

type Link = Arc<Mutex<Register>>;

/// Every acquisition recovers from poisoning: the register holds public
/// values, and a guard's `Drop` takes this lock during unwinding, where a
/// second panic would abort the process.
fn lock(register: &Mutex<Register>) -> MutexGuard<'_, Register> {
    register.lock().unwrap_or_else(PoisonError::into_inner)
}

// ── The seed ────────────────────────────────────────────────────

/// The secret seed of a [`Hedged`] generator: 32 bytes that this device
/// alone holds.
///
/// Create it once per device, from a generator trusted at the time: 32
/// bytes of full entropy, never derived from a passphrase or any other
/// guessable value. When the system's randomness is known to an attacker,
/// every coin a peer received is a value against which a guess of the
/// seed can be checked. Use it for nothing else, and keep it where it is
/// neither synchronised nor backed up nor restored onto another device: a
/// device that holds the seed and reads the same system randomness
/// computes every coin of the other. It is not an identity key. It never
/// changes, so once it is known, every past coin whose system randomness
/// was or becomes known is known too. Replace it when you replace the
/// static key.
///
/// Nothing reads the seed back out of this type:
/// [`from_bytes`](Self::from_bytes) is the only way in. Store the 32 bytes
/// as a secret on this device alone before you wipe your buffer, and load
/// them and pass them to `from_bytes` again at every start. A seed drawn at
/// every run is not one the device keeps.
///
/// One seed per device is not one block counter per device. The counter
/// that keeps two blocks apart is kept per process, and per copy of this
/// crate linked into it. Two processes that use the same seed, such as an
/// application and its extension, each count from zero: give each a
/// context of its own, a public label ([`Hedged::with_context`]).
///
/// [`from_bytes`](Self::from_bytes) copies the seed into one allocation.
/// Every generator made from this value shares that allocation and copies
/// no seed bytes; it is wiped when its last holder, this value or a
/// generator, is dropped. The buffer you passed stays yours to wipe, and
/// can be wiped at once.
///
/// An all-zero seed is refused. It would give output that rests on the
/// system's randomness alone, without a sign that anything was wrong.
///
/// Not `Clone`: make every generator from the one owner, by reference. It
/// is `Send` and `Sync`.
pub struct HedgedSeed {
    seed: Arc<Wiped<[u8; 32]>>,
}

impl HedgedSeed {
    /// Length in bytes of the seed.
    pub const SIZE: usize = 32;

    /// Copies `bytes` into a new allocation. The caller's buffer stays the
    /// caller's to wipe.
    ///
    /// # Errors
    ///
    /// [`HedgedSeedError::AllZero`] if every byte is zero.
    pub fn from_bytes(bytes: &[u8; Self::SIZE]) -> Result<Self, HedgedSeedError> {
        if bytes.iter().fold(0u8, |acc, b| acc | b) == 0 {
            return Err(HedgedSeedError::AllZero);
        }
        // Zeros first, then filled where it stays: no move leaves an image
        // of the seed.
        let mut seed = Arc::new(Wiped::new([0u8; Self::SIZE]));
        Arc::get_mut(&mut seed)
            .expect("a new allocation has one holder")
            .copy_from_slice(bytes);
        Ok(Self { seed })
    }
}

impl fmt::Debug for HedgedSeed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("HedgedSeed(..)")
    }
}

/// Why [`HedgedSeed::from_bytes`] refused a seed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum HedgedSeedError {
    /// The seed was all zero bytes: a buffer that was never filled.
    AllZero,
}

impl fmt::Display for HedgedSeedError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AllZero => f.write_str("the hedged generator's seed is all zero bytes"),
        }
    }
}

impl std::error::Error for HedgedSeedError {}

// ── The generator ───────────────────────────────────────────────

/// A generator that mixes a secret seed into every output of another
/// generator.
///
/// Give it a [`HedgedSeed`] and a source of fresh randomness `E`. Every
/// block of up to 32 output bytes is then computed from the seed, from 32
/// bytes read from `E` for that block and no other, and from a 64-bit
/// counter shared by every `Hedged` in the process:
///
/// ```text
/// x    = 32 bytes from E, read now
/// prk  = HMAC-SHA-512(seed, x)
/// out  = HMAC-SHA-512(prk, info ‖ 0x01), first 32 bytes
/// info = "hiss/hedged/v1" ‖ purpose ‖ counter ‖ offset ‖ context ‖ binding
/// ```
///
/// This is HKDF-SHA-512 (RFC 5869) with the seed as salt, in the shape of
/// RFC 8937. A PQNoise handshake draws its ephemeral key seed and its
/// encapsulation coins from the provider's generator and draws nothing
/// else, so every coin this side draws passes through it. **For a
/// PQNoise handshake wrap the provider in [`HedgedKem`]**, which tells
/// this generator what each block is for; `purpose`, `offset` and
/// `binding` are zero without it. Use the generator directly for the
/// classical curves:
/// `EphemeralOnly::new(Hedged::new(&seed, UnwrapErr(SysRng)))`.
///
/// # What it gives
///
/// * While the seed is secret, an attacker who can predict `E`, or who
///   later learns every byte `E` returned, still cannot predict an
///   output, provided no two blocks were computed from the same bytes of
///   `E`, the same counter, context and binding. This assumes
///   HMAC-SHA-512 is a pseudorandom function.
/// * If the seed is known and `E` is sound, the outputs are as
///   unpredictable as `E`. This assumes of HMAC what HKDF assumes.
/// * If both are known, every output is known.
///
/// It is not a health check: a source that returns the same bytes at
/// every read, or zeros, is not detected, and handshakes keep working.
/// The construction has not been reviewed. The paper that defines PQNoise
/// calls this role `GenRand`; its results are about the paper's protocol,
/// which hiss's handshakes differ from ([`docs/pqnoise.md`][pqnoise]), and
/// are not claimed here.
///
/// # What it needs
///
/// `E` must read the operating system at every call: `getrandom::SysRng`,
/// which `rand` re-exports as `rand::rngs::SysRng`. A generator seeded
/// earlier and kept in the process, such as `rand::rng()` or a `StdRng`,
/// repeats in a forked child, and this type cannot tell.
///
/// When `E` cannot fail, `Hedged<E>` is a `CryptoRng`. When it can, as
/// `SysRng` can, `Hedged<E>` is a `TryCryptoRng` that returns `E`'s
/// error, and you choose what a failure does: `UnwrapErr` makes it a
/// panic, which unwinds through the handshake call, or aborts the process
/// under `panic = "abort"`. An output is never produced without a
/// successful read of `E`. When `try_fill_bytes` returns an error the
/// destination has been zeroed: treat it as unwritten.
///
/// [`with_context`](Self::with_context) mixes bytes of your choosing into
/// every block. Use it for a label that keeps apart the things one seed
/// is used for (classical handshakes, each process that shares the seed,
/// anything you will hand to someone, such as a nonce, a generated
/// pre-shared key or a one-off code), and for a value that comes from
/// outside whatever can be restored or copied. A context must be public,
/// or impossible to guess. It is never a place for a secret that can be
/// guessed: if the seed and the system randomness are both known, a guess
/// of the context can be checked against the ephemeral key and the
/// ciphertexts on the wire, by someone who holds no key.
///
/// # What this does not do
///
/// It does not protect a party whose whole state repeats: a forked
/// process, a restored snapshot or a cloned machine in which `E` repeats
/// as well, or an `E` that is a fixed test seed. A block computed twice
/// from the same seed, the same bytes of `E`, the same counter, offset,
/// context and binding is the same block, whatever it is used for the
/// second time. A party in that state recomputes the same secrets, and the keys
/// of a session depend on the secrets, not on the payloads or on the rest
/// of the transcript; so whatever its earlier keys protected can be
/// exposed or accepted again, and hiss offers it no protection, with this
/// generator or without. The only thing that helps is an input that the
/// repeat does not repeat. See [`docs/pqnoise.md`][pqnoise], "Randomness:
/// a state that repeats".
///
/// # What is wiped
///
/// The seed's allocation, when its last holder is dropped. For each
/// block, the buffers hiss owns: the 32 bytes read from `E`, the
/// extracted key and the expanded output. The context digest, on drop.
/// Not wiped, as for ML-KEM: the keyed HMAC states and the output
/// temporaries `cryptoxide` creates while computing, and the image a move
/// leaves behind.
///
/// Not `Clone`: a copy would share this generator's link to its
/// [`HedgedKem`], and a copy of a stateful `E` repeats its output. A
/// provider that derives `Clone` from its generator is therefore not
/// `Clone` either.
///
/// [pqnoise]: https://github.com/primetype/hiss/blob/main/docs/pqnoise.md
pub struct Hedged<E> {
    /// One more holder of the seed's allocation.
    seed: Arc<Wiped<[u8; 32]>>,
    entropy: E,
    /// The context digest, in an allocation this generator owns.
    context: Option<Box<Wiped<[u8; 64]>>>,
    /// The register of the [`HedgedKem`] this generator was last given to.
    link: Option<Link>,
    /// A counter of this instance's own, set by `counting_from`.
    #[cfg(test)]
    own_counter: Option<u64>,
}

impl<E> Hedged<E> {
    /// One more holder of `seed`; no seed bytes are copied. `entropy` is
    /// read for 32 bytes per block.
    pub fn new(seed: &HedgedSeed, entropy: E) -> Self {
        Self {
            seed: Arc::clone(&seed.seed),
            entropy,
            context: None,
            link: None,
            #[cfg(test)]
            own_counter: None,
        }
    }

    /// Mix `context` into every block. Replaces an earlier context.
    /// A context must be public, or impossible to guess; it is never a
    /// place for a secret that can be guessed (see "What it needs" on
    /// the type).
    #[must_use]
    pub fn with_context(mut self, context: &[u8]) -> Self {
        let mut digest = Box::new(Wiped::new([0u8; 64]));
        let mut ctx = Sha512::new();
        ctx.update_mut(CONTEXT_LABEL);
        ctx.update_mut(context);
        let mut computed = ctx.finalize();
        let computed = WipeInPlace::new(&mut computed);
        digest.copy_from_slice(&computed[..]);
        // The earlier digest, if any, is wiped as it is dropped here.
        self.context = Some(digest);
        self
    }

    /// The counter value for the next block.
    fn next_counter(&mut self) -> u64 {
        #[cfg(test)]
        if let Some(n) = &mut self.own_counter {
            let value = *n;
            *n = value.wrapping_add(1);
            return value;
        }
        next_block()
    }

    /// What the next block of `len` bytes is for: the purpose, the binding
    /// and the offset of the wrapped call in flight, or `(0, zeros, 0)`
    /// when none is. Counts the block under the lock, which is released
    /// before this returns.
    fn place(&self, len: usize) -> (u8, [u8; 64], u32) {
        let Some(link) = &self.link else {
            return (UNBOUND, [0u8; 64], 0);
        };
        let mut register = lock(link);
        let Some((purpose, binding)) = register.armed else {
            return (UNBOUND, [0u8; 64], 0);
        };
        let count = register.drawn;
        register.drawn = count.saturating_add(u64::try_from(len).unwrap_or(u64::MAX));
        let offset = match u32::try_from(count) {
            Ok(offset) => offset,
            Err(_) => {
                register.overrun = true;
                u32::MAX
            }
        };
        (purpose, binding, offset)
    }
}

impl<E: TryCryptoRng> Hedged<E> {
    /// One block of at most 32 bytes into `out`.
    ///
    /// The source is read first, with no lock held: when the read fails,
    /// nothing has been counted and the register has recorded nothing.
    fn block(&mut self, out: &mut [u8]) -> Result<(), E::Error> {
        debug_assert!(out.len() <= BLOCK);
        let mut x = Wiped::new([0u8; BLOCK]);
        self.entropy.try_fill_bytes(&mut x[..])?;
        let n = self.next_counter();
        let (purpose, binding, offset) = self.place(out.len());
        let context: &[u8; 64] = match &self.context {
            Some(digest) => digest,
            None => &[0u8; 64],
        };
        let mut okm = Wiped::new([0u8; 64]);
        hkdf_first_block(
            &self.seed[..],
            &x[..],
            &[
                LABEL,
                &[purpose],
                &n.to_be_bytes(),
                &offset.to_be_bytes(),
                context,
                &binding,
            ],
            &mut okm,
        );
        out.copy_from_slice(&okm[..out.len()]);
        Ok(())
    }
}

/// Zeroes a destination unless the request that writes it completes, on the
/// error path and on an unwind alike.
struct ZeroUnlessDone<'a> {
    dst: &'a mut [u8],
    done: bool,
}

impl Drop for ZeroUnlessDone<'_> {
    fn drop(&mut self) {
        if !self.done {
            zeroize_bytes(self.dst);
        }
    }
}

impl<E: TryCryptoRng> TryRng for Hedged<E> {
    type Error = E::Error;

    /// One block.
    fn try_next_u32(&mut self) -> Result<u32, E::Error> {
        let mut bytes = [0u8; 4];
        self.block(&mut bytes)?;
        Ok(u32::from_le_bytes(bytes))
    }

    /// One block.
    fn try_next_u64(&mut self) -> Result<u64, E::Error> {
        let mut bytes = [0u8; 8];
        self.block(&mut bytes)?;
        Ok(u64::from_le_bytes(bytes))
    }

    /// One block per 32 bytes of `dst`, each with its own read of the
    /// source. On an error `dst` is zeroed: no partial output is left.
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), E::Error> {
        let mut guard = ZeroUnlessDone { dst, done: false };
        for chunk in guard.dst.chunks_mut(BLOCK) {
            self.block(chunk)?;
        }
        guard.done = true;
        Ok(())
    }
}

impl<E: TryCryptoRng> TryCryptoRng for Hedged<E> {}

impl<E> fmt::Debug for Hedged<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Hedged").finish_non_exhaustive()
    }
}

/// Test-only access: a counter of this instance's own, the register's count.
#[cfg(test)]
impl<E> Hedged<E> {
    /// This generator counts on its own from `n` and leaves the
    /// process-wide counter alone.
    fn counting_from(mut self, n: u64) -> Self {
        self.own_counter = Some(n);
        self
    }

    /// Sets the byte count of the wrapped call in flight, as if that many
    /// bytes had been drawn during it. For a test inner provider to call
    /// from inside the wrapped call: arming resets the count.
    fn set_drawn_for_test(&self, drawn: u64) {
        if let Some(link) = &self.link {
            lock(link).drawn = drawn;
        }
    }
}
