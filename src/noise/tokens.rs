//! Type-level tokens for Noise handshake patterns.
//!
//! Each token is a zero-sized type representing a single operation
//! in a Noise handshake message. Tokens are composed into messages
//! using [`Cons`]/[`Nil`] type-level lists.
//!
//! # Wire size computation
//!
//! The [`WireSize`] trait computes the exact byte size of a token
//! list at compile time. Four tokens contribute bytes to the wire:
//! `E` and `S`, and in PQNoise `Ekem` and `Skem`:
//!
//! - **`E`** — always `PUBLIC_KEY_SIZE` (plaintext ephemeral).
//! - **`S`** — `PUBLIC_KEY_SIZE` if unkeyed, or
//!   `PUBLIC_KEY_SIZE + TAG_SIZE` if a cipher key has been
//!   established by a preceding DH, KEM or PSK token.
//! - **`Ekem`** — always `CIPHERTEXT_SIZE` (the ciphertext to the peer's
//!   ephemeral travels in the clear).
//! - **`Skem`** — `CIPHERTEXT_SIZE` if unkeyed, or
//!   `CIPHERTEXT_SIZE + TAG_SIZE` if keyed.
//!
//! The two KEM tokens also transition the symmetric state to *keyed*. The
//! DH tokens (`Ee`, `Es`, `Se`, `Ss`) and `Psk` contribute zero bytes but
//! do the same. This transition is monotonic — once keyed, it stays keyed.
//!
//! The DH tokens are implemented only over a
//! [`DhCurve`] and the KEM tokens only over a
//! [`KemCurve`], so a token list cannot be sized
//! against a curve of the other family.
//!
//! The trait tracks both keyed and unkeyed branches simultaneously,
//! using const-`if` to propagate the keyed state through the
//! Cons-list. This avoids unstable `generic_const_exprs`.

use std::marker::PhantomData;

use super::cipher::Cipher;
use crate::curve::{Curve, Dh, DhCurve, Kem, KemCurve};

// ── Handshake tokens ────────────────────────────────────────────

/// Generate and transmit a local ephemeral public key.
pub struct E;

/// Transmit the local static public key (encrypted after key material is established).
pub struct S;

/// DH between both parties' ephemeral keys.
pub struct Ee;

/// DH between initiator's ephemeral and responder's static key.
pub struct Es;

/// DH between initiator's static and responder's ephemeral key.
pub struct Se;

/// DH between both parties' static keys.
pub struct Ss;

/// Inject a pre-shared key into the handshake state.
///
/// The handshake token, not the key: the pre-shared key is
/// [`hiss::psk::Psk`](crate::psk::Psk).
pub struct Psk;

/// Encapsulate to the peer's **ephemeral** KEM key (PQNoise `ekem`).
///
/// The sender encapsulates to the peer's ephemeral public key and sends the
/// ciphertext in the clear; both sides `MixHash` the ciphertext, then
/// `MixKey` the shared secret. The receiver decapsulates with its own
/// ephemeral, which is then destroyed. See [`docs/pqnoise.md`][pqnoise].
///
/// [pqnoise]: https://github.com/primetype/hiss/blob/main/docs/pqnoise.md
pub struct Ekem;

/// Encapsulate to the peer's **static** KEM key (PQNoise `skem`).
///
/// The sender encapsulates to the peer's static public key, sends the
/// ciphertext with `EncryptAndHash` (in the clear, plus `MixHash`, while the
/// cipher is unkeyed), then `MixKeyAndHash`es the shared secret. The
/// receiver decapsulates with its static key. See [`docs/pqnoise.md`][pqnoise].
///
/// [pqnoise]: https://github.com/primetype/hiss/blob/main/docs/pqnoise.md
pub struct Skem;

// ── Type-level list ─────────────────────────────────────────────

/// Terminator for a type-level list.
pub struct Nil;

/// Cons cell: head `H` followed by tail `T`.
pub struct Cons<H, T>(PhantomData<fn() -> (H, T)>);

// ── Message direction ───────────────────────────────────────────

/// Message sent by the initiator (→).
pub struct ToResponder;

/// Message sent by the responder (←).
pub struct ToInitiator;

/// A directed message: a direction paired with a list of tokens.
pub struct Message<Dir, Tokens>(PhantomData<fn() -> (Dir, Tokens)>);

// ── PSK presence (compile-time) ─────────────────────────────────

/// Per-token flag: whether a token is the [`Psk`] token.
///
/// Total over every token (so the fold never needs negative reasoning), this
/// is the leaf of the [`ContainsPsk`] fold that derives a pattern's PSK
/// modifier from its message list rather than a hand-written constant.
#[doc(hidden)]
pub trait TokenFlag {
    /// `true` only for [`Psk`].
    const IS_PSK: bool;
}
impl TokenFlag for E {
    const IS_PSK: bool = false;
}
impl TokenFlag for S {
    const IS_PSK: bool = false;
}
impl TokenFlag for Ee {
    const IS_PSK: bool = false;
}
impl TokenFlag for Es {
    const IS_PSK: bool = false;
}
impl TokenFlag for Se {
    const IS_PSK: bool = false;
}
impl TokenFlag for Ss {
    const IS_PSK: bool = false;
}
impl TokenFlag for Psk {
    const IS_PSK: bool = true;
}
impl TokenFlag for Ekem {
    const IS_PSK: bool = false;
}
impl TokenFlag for Skem {
    const IS_PSK: bool = false;
}

/// Fold over a single message's token list: `true` if any token is [`Psk`].
#[doc(hidden)]
pub trait TokensContainPsk {
    /// Whether the token list contains a [`Psk`] token.
    const VALUE: bool;
}
impl TokensContainPsk for Nil {
    const VALUE: bool = false;
}
impl<Tok: TokenFlag, Rest: TokensContainPsk> TokensContainPsk for Cons<Tok, Rest> {
    const VALUE: bool = Tok::IS_PSK || Rest::VALUE;
}

/// Fold over a pattern's message list: `true` if any message contains a
/// [`Psk`] token.
///
/// Derives a pattern's PSK modifier directly from its `Messages`, so the
/// derived `HAS_PSK` cannot drift out of sync with the token sequence. This is
/// a separate trait from [`TokensContainPsk`] because the two fold over
/// different `Cons` shapes (`Cons<Message, _>` vs `Cons<Token, _>`), which a
/// single trait could not cover without an overlapping impl.
#[doc(hidden)]
pub trait ContainsPsk {
    /// Whether the message list contains a [`Psk`] token.
    const VALUE: bool;
}
impl ContainsPsk for Nil {
    const VALUE: bool = false;
}
impl<Dir, Toks: TokensContainPsk, Rest: ContainsPsk> ContainsPsk
    for Cons<Message<Dir, Toks>, Rest>
{
    const VALUE: bool = <Toks as TokensContainPsk>::VALUE || <Rest as ContainsPsk>::VALUE;
}

// ── Token family (compile-time) ─────────────────────────────────

/// The family of a token that belongs to neither key-agreement family:
/// `e`, `s` and `psk` appear in DH and KEM patterns alike.
#[doc(hidden)]
pub struct AnyFamily;

/// Per-token family: [`Dh`] for the DH tokens, [`Kem`] for the KEM tokens,
/// [`AnyFamily`] for `e`, `s` and `psk`.
#[doc(hidden)]
pub trait TokenFamily {
    /// The token's family marker.
    type Family;
}
impl TokenFamily for E {
    type Family = AnyFamily;
}
impl TokenFamily for S {
    type Family = AnyFamily;
}
impl TokenFamily for Psk {
    type Family = AnyFamily;
}
impl TokenFamily for Ee {
    type Family = Dh;
}
impl TokenFamily for Es {
    type Family = Dh;
}
impl TokenFamily for Se {
    type Family = Dh;
}
impl TokenFamily for Ss {
    type Family = Dh;
}
impl TokenFamily for Ekem {
    type Family = Kem;
}
impl TokenFamily for Skem {
    type Family = Kem;
}

/// The join of two token families. [`Dh`] and [`Kem`] have **no** join: a
/// pattern mixing DH and KEM tokens has no family, so it implements neither
/// [`Pattern`](super::Pattern) nor anything built on it.
#[doc(hidden)]
#[diagnostic::on_unimplemented(
    message = "this Noise pattern mixes Diffie–Hellman tokens (`ee`/`es`/`se`/`ss`) with key-encapsulation tokens (`ekem`/`skem`)",
    label = "a pattern is either a DH pattern or a KEM (PQNoise) pattern"
)]
pub trait JoinFamily<Other> {
    /// The family of both together.
    type Joined;
}
impl<F> JoinFamily<F> for AnyFamily {
    type Joined = F;
}
impl JoinFamily<AnyFamily> for Dh {
    type Joined = Dh;
}
impl JoinFamily<Dh> for Dh {
    type Joined = Dh;
}
impl JoinFamily<AnyFamily> for Kem {
    type Joined = Kem;
}
impl JoinFamily<Kem> for Kem {
    type Joined = Kem;
}

/// Resolve a joined family to the curve family a pattern needs: a pattern
/// with no DH and no KEM token (only `e`, `s`, `psk`) is a DH pattern, as it
/// always has been.
#[doc(hidden)]
pub trait ResolveFamily {
    /// [`Dh`] or [`Kem`].
    type Resolved;
}
impl ResolveFamily for AnyFamily {
    type Resolved = Dh;
}
impl ResolveFamily for Dh {
    type Resolved = Dh;
}
impl ResolveFamily for Kem {
    type Resolved = Kem;
}

/// Fold over a single message's token list: the join of its tokens'
/// families.
#[doc(hidden)]
pub trait TokensFamily {
    /// The joined family of the token list.
    type Family;
}
impl TokensFamily for Nil {
    type Family = AnyFamily;
}
impl<Tok, Rest> TokensFamily for Cons<Tok, Rest>
where
    Tok: TokenFamily,
    Rest: TokensFamily,
    <Tok as TokenFamily>::Family: JoinFamily<<Rest as TokensFamily>::Family>,
{
    type Family =
        <<Tok as TokenFamily>::Family as JoinFamily<<Rest as TokensFamily>::Family>>::Joined;
}

/// Fold over a pattern's message list: the family its tokens resolve to —
/// [`Dh`] or [`Kem`]. A message list that mixes the two has no family.
///
/// A bound on [`Pattern::Messages`](super::Pattern::Messages), and through
/// it the tie between a pattern and the curve of a
/// [`Protocol`](super::Protocol): a DH pattern needs a
/// [`DhCurve`](crate::curve::DhCurve), a KEM pattern a
/// [`KemCurve`](crate::curve::KemCurve).
#[doc(hidden)]
pub trait MessagesFamily {
    /// The joined family of every message (before resolution).
    type Joined: ResolveFamily;
    /// [`Dh`] or [`Kem`].
    type Family;
}
impl MessagesFamily for Nil {
    type Joined = AnyFamily;
    type Family = Dh;
}
impl<Dir, Toks, Rest> MessagesFamily for Cons<Message<Dir, Toks>, Rest>
where
    Toks: TokensFamily,
    Rest: MessagesFamily,
    <Toks as TokensFamily>::Family: JoinFamily<<Rest as MessagesFamily>::Joined>,
    <<Toks as TokensFamily>::Family as JoinFamily<<Rest as MessagesFamily>::Joined>>::Joined:
        ResolveFamily,
{
    type Joined =
        <<Toks as TokensFamily>::Family as JoinFamily<<Rest as MessagesFamily>::Joined>>::Joined;
    type Family = <Self::Joined as ResolveFamily>::Resolved;
}

// ── Wire size computation ─────────────────────────────────────────

/// Compile-time wire size computation for Noise handshake tokens.
///
/// Computes the total bytes a token or token list contributes to the
/// wire, and tracks whether the symmetric state becomes keyed. Both
/// keyed and unkeyed starting states are computed simultaneously,
/// avoiding unstable const generic chaining.
///
/// The `HAS_PSK` parameter reflects the pattern's PSK modifier — it
/// affects whether the [`E`] token calls `mix_key`, which transitions
/// the symmetric state to keyed.
pub trait WireSize<Cu: Curve, Ci: Cipher, const HAS_PSK: bool> {
    /// Wire bytes when the symmetric state starts unkeyed.
    const SIZE_UNKEYED: usize;
    /// Wire bytes when the symmetric state starts keyed.
    const SIZE_KEYED: usize;
    /// Whether the state is keyed after processing, given an unkeyed start.
    const KEYED_AFTER_UNKEYED: bool;
    /// Whether the state is keyed after processing, given a keyed start.
    const KEYED_AFTER_KEYED: bool;
}

// ── E ──────────────────────────────────────────────────────────────
// Always writes PUBLIC_KEY_SIZE bytes (ephemeral is never encrypted).
// In a PSK pattern, E also calls mix_key(e_pub), transitioning to keyed.

impl<Cu: Curve, Ci: Cipher> WireSize<Cu, Ci, false> for E {
    const SIZE_UNKEYED: usize = Cu::PUBLIC_KEY_SIZE;
    const SIZE_KEYED: usize = Cu::PUBLIC_KEY_SIZE;
    const KEYED_AFTER_UNKEYED: bool = false;
    const KEYED_AFTER_KEYED: bool = true;
}

impl<Cu: Curve, Ci: Cipher> WireSize<Cu, Ci, true> for E {
    const SIZE_UNKEYED: usize = Cu::PUBLIC_KEY_SIZE;
    const SIZE_KEYED: usize = Cu::PUBLIC_KEY_SIZE;
    const KEYED_AFTER_UNKEYED: bool = true; // PSK pattern: E calls mix_key
    const KEYED_AFTER_KEYED: bool = true;
}

// ── S ──────────────────────────────────────────────────────────────
// Plaintext when unkeyed (PUBLIC_KEY_SIZE), encrypted when keyed
// (PUBLIC_KEY_SIZE + TAG_SIZE). S itself does not call mix_key.

impl<Cu: Curve, Ci: Cipher, const HAS_PSK: bool> WireSize<Cu, Ci, HAS_PSK> for S {
    const SIZE_UNKEYED: usize = Cu::PUBLIC_KEY_SIZE;
    const SIZE_KEYED: usize = Cu::PUBLIC_KEY_SIZE + Ci::TAG_SIZE;
    const KEYED_AFTER_UNKEYED: bool = false;
    const KEYED_AFTER_KEYED: bool = true;
}

// ── DH tokens (Ee, Es, Se, Ss) ────────────────────────────────────
// Zero wire bytes. All call mix_key, transitioning to keyed.

impl<Cu: DhCurve, Ci: Cipher, const HAS_PSK: bool> WireSize<Cu, Ci, HAS_PSK> for Ee {
    const SIZE_UNKEYED: usize = 0;
    const SIZE_KEYED: usize = 0;
    const KEYED_AFTER_UNKEYED: bool = true;
    const KEYED_AFTER_KEYED: bool = true;
}

impl<Cu: DhCurve, Ci: Cipher, const HAS_PSK: bool> WireSize<Cu, Ci, HAS_PSK> for Es {
    const SIZE_UNKEYED: usize = 0;
    const SIZE_KEYED: usize = 0;
    const KEYED_AFTER_UNKEYED: bool = true;
    const KEYED_AFTER_KEYED: bool = true;
}

impl<Cu: DhCurve, Ci: Cipher, const HAS_PSK: bool> WireSize<Cu, Ci, HAS_PSK> for Se {
    const SIZE_UNKEYED: usize = 0;
    const SIZE_KEYED: usize = 0;
    const KEYED_AFTER_UNKEYED: bool = true;
    const KEYED_AFTER_KEYED: bool = true;
}

impl<Cu: DhCurve, Ci: Cipher, const HAS_PSK: bool> WireSize<Cu, Ci, HAS_PSK> for Ss {
    const SIZE_UNKEYED: usize = 0;
    const SIZE_KEYED: usize = 0;
    const KEYED_AFTER_UNKEYED: bool = true;
    const KEYED_AFTER_KEYED: bool = true;
}

// ── Ekem / Skem ────────────────────────────────────────────────────
// Only over a KemCurve: the ciphertext's bytes. `ekem` is always in the
// clear; `skem` is encrypted (ciphertext + tag) once keyed. Both key the
// state.

impl<Cu: KemCurve, Ci: Cipher, const HAS_PSK: bool> WireSize<Cu, Ci, HAS_PSK> for Ekem {
    const SIZE_UNKEYED: usize = Cu::CIPHERTEXT_SIZE;
    const SIZE_KEYED: usize = Cu::CIPHERTEXT_SIZE;
    const KEYED_AFTER_UNKEYED: bool = true;
    const KEYED_AFTER_KEYED: bool = true;
}

impl<Cu: KemCurve, Ci: Cipher, const HAS_PSK: bool> WireSize<Cu, Ci, HAS_PSK> for Skem {
    const SIZE_UNKEYED: usize = Cu::CIPHERTEXT_SIZE;
    const SIZE_KEYED: usize = Cu::CIPHERTEXT_SIZE + Ci::TAG_SIZE;
    const KEYED_AFTER_UNKEYED: bool = true;
    const KEYED_AFTER_KEYED: bool = true;
}

// ── Psk ────────────────────────────────────────────────────────────
// Zero wire bytes. Calls mix_key_and_hash, transitioning to keyed.

impl<Cu: Curve, Ci: Cipher, const HAS_PSK: bool> WireSize<Cu, Ci, HAS_PSK> for Psk {
    const SIZE_UNKEYED: usize = 0;
    const SIZE_KEYED: usize = 0;
    const KEYED_AFTER_UNKEYED: bool = true;
    const KEYED_AFTER_KEYED: bool = true;
}

// ── Nil ────────────────────────────────────────────────────────────
// Empty list: zero bytes, keyed state preserved.

impl<Cu: Curve, Ci: Cipher, const HAS_PSK: bool> WireSize<Cu, Ci, HAS_PSK> for Nil {
    const SIZE_UNKEYED: usize = 0;
    const SIZE_KEYED: usize = 0;
    const KEYED_AFTER_UNKEYED: bool = false;
    const KEYED_AFTER_KEYED: bool = true;
}

// ── Cons ───────────────────────────────────────────────────────────
// Recursive: head's KEYED_AFTER selects the tail's branch via const-if.

impl<H, T, Cu: Curve, Ci: Cipher, const HAS_PSK: bool> WireSize<Cu, Ci, HAS_PSK> for Cons<H, T>
where
    H: WireSize<Cu, Ci, HAS_PSK>,
    T: WireSize<Cu, Ci, HAS_PSK>,
{
    const SIZE_UNKEYED: usize = H::SIZE_UNKEYED
        + if H::KEYED_AFTER_UNKEYED {
            T::SIZE_KEYED
        } else {
            T::SIZE_UNKEYED
        };

    const SIZE_KEYED: usize = H::SIZE_KEYED + T::SIZE_KEYED;

    const KEYED_AFTER_UNKEYED: bool = if H::KEYED_AFTER_UNKEYED {
        T::KEYED_AFTER_KEYED
    } else {
        T::KEYED_AFTER_UNKEYED
    };

    const KEYED_AFTER_KEYED: bool = T::KEYED_AFTER_KEYED;
}

/// Zero, for a DH token over a [`DhCurve`]: the term
/// [`noise_message_size!`](crate::noise_message_size) adds for `Ee`, `Es`,
/// `Se` and `Ss`, so that naming one over a non-DH curve does not compile.
#[doc(hidden)]
pub const fn __dh_token_size<Cu: DhCurve>() -> usize {
    0
}

/// A [`KemCurve`]'s ciphertext size: the term
/// [`noise_message_size!`](crate::noise_message_size) adds for `Ekem` and
/// `Skem`, so that naming one over a non-KEM curve does not compile.
#[doc(hidden)]
pub const fn __kem_ciphertext_size<Cu: KemCurve>() -> usize {
    Cu::CIPHERTEXT_SIZE
}

// ── Compile-time message size macro ────────────────────────────────
//
// Computes the total wire size of a Noise handshake message as a true
// `const`, usable in array sizes. The macro walks the token list,
// threading the keyed state through each token, and adds the trailing
// empty-payload tag if the cipher is keyed after all tokens.
//
// Usage:
//
// ```
// const MSG1: usize = noise_message_size!(
//     curve: P256,
//     cipher: ChaChaPoly,
//     has_psk: true,
//     keyed: false,
//     tokens: [E, Es, S, Ss, Psk],
// );
// ```

/// Compute the total wire size of a Noise handshake message at compile
/// time.
///
/// Walks the token list recursively, accumulating sizes and threading
/// the keyed state. Appends `TAG_SIZE` if the cipher is keyed after
/// all tokens (the empty-payload `EncryptAndHash("")` tag).
///
/// The result is a `const`-evaluable `usize` expression.
///
/// # Example
///
/// ```
/// use hiss::noise::curve::MlKem768;
/// use hiss::noise::cipher::ChaChaPoly;
/// use hiss::noise_message_size;
///
/// // pqIK msg1: -> skem, e, s
/// const MSG1: usize = noise_message_size!(
///     curve: MlKem768,
///     cipher: ChaChaPoly,
///     has_psk: false,
///     keyed: false,
///     tokens: [Skem, E, S],
/// );
/// assert_eq!(MSG1, 3488);
/// ```
///
/// A classical token list, for peers that speak classical Noise, is sized
/// the same way over a DH curve (`tokens: [E, Es, S, Ss, Psk]`, for
/// instance).
#[macro_export]
macro_rules! noise_message_size {
    // Entry point — delegates to the recursive accumulator.
    (
        curve: $Cu:ty,
        cipher: $Ci:ty,
        has_psk: $has_psk:tt,
        keyed: $keyed:tt,
        tokens: [$($tokens:tt),* $(,)?],
    ) => {
        $crate::noise_message_size!(@accum
            curve: $Cu,
            cipher: $Ci,
            has_psk: $has_psk,
            keyed: $keyed,
            remaining: [$($tokens),*],
            size: 0,
        )
    };

    // Base case — no tokens left. Add the payload tag if keyed.
    (@accum
        curve: $Cu:ty,
        cipher: $Ci:ty,
        has_psk: $_psk:tt,
        keyed: true,
        remaining: [],
        size: $size:expr,
    ) => {
        $size + <$Ci as $crate::noise::cipher::Cipher>::TAG_SIZE
    };
    (@accum
        curve: $Cu:ty,
        cipher: $Ci:ty,
        has_psk: $_psk:tt,
        keyed: false,
        remaining: [],
        size: $size:expr,
    ) => {
        $size
    };

    // ── Recursive cases ──────────────────────────────────────────
    //
    // Each token needs explicit arms because macro_rules! cannot
    // use a macro invocation result as a tt for the next recursion.
    // The keyed-after logic is inlined per token.

    // E — size: PUBLIC_KEY_SIZE. Keyed-after: true if has_psk, else unchanged.
    (@accum curve: $Cu:ty, cipher: $Ci:ty, has_psk: true, keyed: $keyed:tt,
        remaining: [E $(, $rest:tt)*], size: $size:expr,
    ) => {
        $crate::noise_message_size!(@accum curve: $Cu, cipher: $Ci,
            has_psk: true, keyed: true, remaining: [$($rest),*],
            size: $size + <$Cu as $crate::curve::Curve>::PUBLIC_KEY_SIZE,
        )
    };
    (@accum curve: $Cu:ty, cipher: $Ci:ty, has_psk: false, keyed: $keyed:tt,
        remaining: [E $(, $rest:tt)*], size: $size:expr,
    ) => {
        $crate::noise_message_size!(@accum curve: $Cu, cipher: $Ci,
            has_psk: false, keyed: $keyed, remaining: [$($rest),*],
            size: $size + <$Cu as $crate::curve::Curve>::PUBLIC_KEY_SIZE,
        )
    };

    // S — size: PUBLIC_KEY_SIZE + TAG_SIZE if keyed, else PUBLIC_KEY_SIZE.
    //     Keyed-after: unchanged.
    (@accum curve: $Cu:ty, cipher: $Ci:ty, has_psk: $psk:tt, keyed: true,
        remaining: [S $(, $rest:tt)*], size: $size:expr,
    ) => {
        $crate::noise_message_size!(@accum curve: $Cu, cipher: $Ci,
            has_psk: $psk, keyed: true, remaining: [$($rest),*],
            size: $size + <$Cu as $crate::curve::Curve>::PUBLIC_KEY_SIZE
                        + <$Ci as $crate::noise::cipher::Cipher>::TAG_SIZE,
        )
    };
    (@accum curve: $Cu:ty, cipher: $Ci:ty, has_psk: $psk:tt, keyed: false,
        remaining: [S $(, $rest:tt)*], size: $size:expr,
    ) => {
        $crate::noise_message_size!(@accum curve: $Cu, cipher: $Ci,
            has_psk: $psk, keyed: false, remaining: [$($rest),*],
            size: $size + <$Cu as $crate::curve::Curve>::PUBLIC_KEY_SIZE,
        )
    };

    // DH tokens (Es, Ee, Se, Ss) — zero bytes, always keys the state. The
    // zero is spelled `__dh_token_size::<$Cu>()` so that a DH token over a
    // curve that is not a `DhCurve` (an ML-KEM marker) fails to compile
    // instead of producing a size for a message that cannot exist.
    (@accum curve: $Cu:ty, cipher: $Ci:ty, has_psk: $psk:tt, keyed: $keyed:tt,
        remaining: [Es $(, $rest:tt)*], size: $size:expr,
    ) => {
        $crate::noise_message_size!(@accum curve: $Cu, cipher: $Ci,
            has_psk: $psk, keyed: true, remaining: [$($rest),*],
            size: $size + $crate::noise::tokens::__dh_token_size::<$Cu>(),
        )
    };
    (@accum curve: $Cu:ty, cipher: $Ci:ty, has_psk: $psk:tt, keyed: $keyed:tt,
        remaining: [Ee $(, $rest:tt)*], size: $size:expr,
    ) => {
        $crate::noise_message_size!(@accum curve: $Cu, cipher: $Ci,
            has_psk: $psk, keyed: true, remaining: [$($rest),*],
            size: $size + $crate::noise::tokens::__dh_token_size::<$Cu>(),
        )
    };
    (@accum curve: $Cu:ty, cipher: $Ci:ty, has_psk: $psk:tt, keyed: $keyed:tt,
        remaining: [Se $(, $rest:tt)*], size: $size:expr,
    ) => {
        $crate::noise_message_size!(@accum curve: $Cu, cipher: $Ci,
            has_psk: $psk, keyed: true, remaining: [$($rest),*],
            size: $size + $crate::noise::tokens::__dh_token_size::<$Cu>(),
        )
    };
    (@accum curve: $Cu:ty, cipher: $Ci:ty, has_psk: $psk:tt, keyed: $keyed:tt,
        remaining: [Ss $(, $rest:tt)*], size: $size:expr,
    ) => {
        $crate::noise_message_size!(@accum curve: $Cu, cipher: $Ci,
            has_psk: $psk, keyed: true, remaining: [$($rest),*],
            size: $size + $crate::noise::tokens::__dh_token_size::<$Cu>(),
        )
    };

    // Ekem — size: CIPHERTEXT_SIZE (always in the clear). Keys the state.
    // Only over a `KemCurve`.
    (@accum curve: $Cu:ty, cipher: $Ci:ty, has_psk: $psk:tt, keyed: $keyed:tt,
        remaining: [Ekem $(, $rest:tt)*], size: $size:expr,
    ) => {
        $crate::noise_message_size!(@accum curve: $Cu, cipher: $Ci,
            has_psk: $psk, keyed: true, remaining: [$($rest),*],
            size: $size + $crate::noise::tokens::__kem_ciphertext_size::<$Cu>(),
        )
    };

    // Skem — size: CIPHERTEXT_SIZE + TAG_SIZE if keyed, else
    //     CIPHERTEXT_SIZE. Keys the state. Only over a `KemCurve`.
    (@accum curve: $Cu:ty, cipher: $Ci:ty, has_psk: $psk:tt, keyed: true,
        remaining: [Skem $(, $rest:tt)*], size: $size:expr,
    ) => {
        $crate::noise_message_size!(@accum curve: $Cu, cipher: $Ci,
            has_psk: $psk, keyed: true, remaining: [$($rest),*],
            size: $size + $crate::noise::tokens::__kem_ciphertext_size::<$Cu>()
                        + <$Ci as $crate::noise::cipher::Cipher>::TAG_SIZE,
        )
    };
    (@accum curve: $Cu:ty, cipher: $Ci:ty, has_psk: $psk:tt, keyed: false,
        remaining: [Skem $(, $rest:tt)*], size: $size:expr,
    ) => {
        $crate::noise_message_size!(@accum curve: $Cu, cipher: $Ci,
            has_psk: $psk, keyed: true, remaining: [$($rest),*],
            size: $size + $crate::noise::tokens::__kem_ciphertext_size::<$Cu>(),
        )
    };

    // Psk — zero bytes, always keys the state.
    (@accum curve: $Cu:ty, cipher: $Ci:ty, has_psk: $psk:tt, keyed: $keyed:tt,
        remaining: [Psk $(, $rest:tt)*], size: $size:expr,
    ) => {
        $crate::noise_message_size!(@accum curve: $Cu, cipher: $Ci,
            has_psk: $psk, keyed: true, remaining: [$($rest),*], size: $size,
        )
    };
}

#[cfg(test)]
#[allow(clippy::bool_assert_comparison)]
mod tests {
    use super::*;
    use crate::noise::cipher::ChaChaPoly;
    use crate::noise::curve::P256;

    // IKpsk1 token lists (HAS_PSK = true)
    type Msg1Tokens = Cons<E, Cons<Es, Cons<S, Cons<Ss, Cons<Psk, Nil>>>>>; // -> e, es, s, ss, psk
    type Msg2Tokens = Cons<E, Cons<Ee, Cons<Se, Nil>>>; // <- e, ee, se

    #[test]
    fn ikpsk1_msg1_size() {
        // msg1 starts unkeyed. E writes 65 bytes, Es keys the state,
        // S is encrypted (65 + 16 = 81), Ss and Psk write 0 bytes.
        assert_eq!(
            <Msg1Tokens as WireSize<P256, ChaChaPoly, true>>::SIZE_UNKEYED,
            65 + 81 // e_pub + encrypted(s_pub) + tag
        );
        // After msg1, state is keyed.
        assert_eq!(
            <Msg1Tokens as WireSize<P256, ChaChaPoly, true>>::KEYED_AFTER_UNKEYED,
            true
        );
    }

    #[test]
    fn ikpsk1_msg2_size() {
        // msg2 starts keyed (from msg1). E writes 65 bytes.
        assert_eq!(
            <Msg2Tokens as WireSize<P256, ChaChaPoly, true>>::SIZE_KEYED,
            65
        );
        // Still keyed after msg2.
        assert_eq!(
            <Msg2Tokens as WireSize<P256, ChaChaPoly, true>>::KEYED_AFTER_KEYED,
            true
        );
    }

    #[test]
    fn non_psk_e_does_not_key() {
        // Without PSK modifier, E does not transition to keyed.
        assert_eq!(
            <E as WireSize<P256, ChaChaPoly, false>>::KEYED_AFTER_UNKEYED,
            false
        );

        // Hypothetical non-PSK pattern: e, s (both unkeyed).
        type EsThenS = Cons<E, Cons<S, Nil>>;
        assert_eq!(
            <EsThenS as WireSize<P256, ChaChaPoly, false>>::SIZE_UNKEYED,
            65 + 65 // both plaintext
        );
    }

    #[test]
    fn dh_before_s_encrypts_s() {
        // e, es, s — Es keys the state, so S is encrypted.
        type EEsS = Cons<E, Cons<Es, Cons<S, Nil>>>;
        assert_eq!(
            <EEsS as WireSize<P256, ChaChaPoly, false>>::SIZE_UNKEYED,
            65 + (65 + 16) // E plaintext (65), Es (0), S encrypted (65 + 16)
        );
    }

    // ── noise_message_size! macro tests ────────────────────────────

    #[test]
    fn macro_ikpsk1_msg1() {
        // -> e, es, s, ss, psk (starts unkeyed, HAS_PSK = true)
        // e(65) + es(0,keys) + s(65+16) + ss(0) + psk(0) + payload_tag(16) = 162
        const SIZE: usize = noise_message_size!(
            curve: P256,
            cipher: ChaChaPoly,
            has_psk: true,
            keyed: false,
            tokens: [E, Es, S, Ss, Psk],
        );
        assert_eq!(SIZE, 162);
    }

    #[test]
    fn macro_ikpsk1_msg2() {
        // <- e, ee, se (starts keyed, HAS_PSK = true)
        // e(65) + ee(0) + se(0) + payload_tag(16) = 81
        const SIZE: usize = noise_message_size!(
            curve: P256,
            cipher: ChaChaPoly,
            has_psk: true,
            keyed: true,
            tokens: [E, Ee, Se],
        );
        assert_eq!(SIZE, 81);
    }

    #[test]
    fn macro_n_msg1() {
        // -> e, es (starts unkeyed, no PSK)
        // e(65) + es(0,keys) + payload_tag(16) = 81
        const SIZE: usize = noise_message_size!(
            curve: P256,
            cipher: ChaChaPoly,
            has_psk: false,
            keyed: false,
            tokens: [E, Es],
        );
        assert_eq!(SIZE, 81);
    }

    #[test]
    fn macro_k_msg1() {
        // -> e, es, ss (starts unkeyed, no PSK)
        // e(65) + es(0,keys) + ss(0) + payload_tag(16) = 81
        const SIZE: usize = noise_message_size!(
            curve: P256,
            cipher: ChaChaPoly,
            has_psk: false,
            keyed: false,
            tokens: [E, Es, Ss],
        );
        assert_eq!(SIZE, 81);
    }

    #[test]
    fn macro_kpsk0_msg1() {
        // -> psk, e, es, ss (starts unkeyed, HAS_PSK = true)
        // psk(0,keys) + e(65) + es(0) + ss(0) + payload_tag(16) = 81
        const SIZE: usize = noise_message_size!(
            curve: P256,
            cipher: ChaChaPoly,
            has_psk: true,
            keyed: false,
            tokens: [Psk, E, Es, Ss],
        );
        assert_eq!(SIZE, 81);
    }

    #[test]
    fn macro_non_psk_e_s_unkeyed() {
        // Hypothetical: -> e, s (no PSK, no DH before S)
        // e(65) + s(65, plaintext because unkeyed) = 130
        // No payload tag — state is never keyed.
        const SIZE: usize = noise_message_size!(
            curve: P256,
            cipher: ChaChaPoly,
            has_psk: false,
            keyed: false,
            tokens: [E, S],
        );
        assert_eq!(SIZE, 130);
    }

    #[test]
    fn macro_dh_before_s_encrypts_s() {
        // -> e, es, s (no PSK, Es keys the state before S)
        // e(65) + es(0,keys) + s(65+16) + payload_tag(16) = 162
        const SIZE: usize = noise_message_size!(
            curve: P256,
            cipher: ChaChaPoly,
            has_psk: false,
            keyed: false,
            tokens: [E, Es, S],
        );
        assert_eq!(SIZE, 162);
    }

    #[test]
    fn macro_sizes_are_const() {
        // Prove that the macro output is usable as an array size.
        const MSG1: usize = noise_message_size!(
            curve: P256,
            cipher: ChaChaPoly,
            has_psk: true,
            keyed: false,
            tokens: [E, Es, S, Ss, Psk],
        );
        const MSG2: usize = noise_message_size!(
            curve: P256,
            cipher: ChaChaPoly,
            has_psk: true,
            keyed: true,
            tokens: [E, Ee, Se],
        );
        let _buf1: [u8; MSG1] = [0u8; 162];
        let _buf2: [u8; MSG2] = [0u8; 81];
    }

    #[test]
    fn macro_matches_wire_size_trait() {
        // Cross-check: macro output must match the WireSize trait computation
        // for every pattern we support.

        // IKpsk1 msg1 (WireSize: SIZE_UNKEYED + payload_tag)
        let trait_msg1 =
            <Msg1Tokens as WireSize<P256, ChaChaPoly, true>>::SIZE_UNKEYED + ChaChaPoly::TAG_SIZE; // payload tag (keyed after all tokens)
        const MACRO_MSG1: usize = noise_message_size!(
            curve: P256, cipher: ChaChaPoly, has_psk: true, keyed: false,
            tokens: [E, Es, S, Ss, Psk],
        );
        assert_eq!(MACRO_MSG1, trait_msg1);

        // IKpsk1 msg2 (WireSize: SIZE_KEYED + payload_tag)
        let trait_msg2 =
            <Msg2Tokens as WireSize<P256, ChaChaPoly, true>>::SIZE_KEYED + ChaChaPoly::TAG_SIZE;
        const MACRO_MSG2: usize = noise_message_size!(
            curve: P256, cipher: ChaChaPoly, has_psk: true, keyed: true,
            tokens: [E, Ee, Se],
        );
        assert_eq!(MACRO_MSG2, trait_msg2);
    }
}
