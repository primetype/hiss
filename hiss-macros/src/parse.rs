//! Parser for the `noise!` pattern DSL.
//!
//! The input mirrors the Noise specification's pattern notation
//! verbatim — it survives Rust's lexer because every piece of the
//! notation happens to be a valid Rust token (`->` is one token, `<-`
//! arrives as an adjacent `<` `-` pair, `...` is one token, the rest
//! are identifiers and commas):
//!
//! ```text
//! noise! {
//!     /// Enrolment channel between a device and the hub it was enrolled with.
//!     pub Ceremony as "pqIKpsk1"<MlKem768, ChaChaPoly, Blake2b> {
//!         <- s
//!         ...
//!         -> skem, e, s, psk
//!         <- ekem, skem
//!     }
//! }
//! ```
//!
//! Lines before the `...` separator are pre-messages; lines after it
//! are the handshake messages. Without a `...` the whole body is
//! handshake messages (patterns like `pqXX`/`XX` have no pre-messages).
//!
//! A handshake message line may end with a bracketed length, e.g.
//! `-> skem, e, s [12]`: the message carries a 12-byte application
//! payload as its tail (Noise sanctions a payload on every handshake
//! message). The suffix is this DSL's one extension to the
//! specification's notation — the spec's tables leave payloads
//! implicit. It is valid only on a handshake message of a suite-mode
//! invocation (a pre-message conveys no wire message, and marker mode
//! generates no state machines to carry one), and `[0]` is rejected —
//! no suffix already means an empty payload.
//!
//! A pattern built from the key-encapsulation tokens `ekem` and `skem` is a
//! PQNoise pattern. Its wire name must start with `pq`, which a Rust type
//! name cannot (clippy's naming lints), so the name may be given
//! explicitly: `pub PqIK as "pqIK"<MlKem768, ChaChaPoly, Sha512> { … }`.
//! Without `as`, the wire name is the identifier. A pattern mixing DH and
//! KEM tokens is rejected here; a DH pattern's wire name must not start
//! with `pq`, and a KEM pattern's must, followed by an uppercase letter
//! (`pqIK`, not `pq0` or `pqpq`). hiss defines the `pq` namespace, so a KEM
//! pattern under the wire name of one hiss ships (`pqIK`, …) must have that
//! pattern's tokens. Classical names are the Noise specification's and are
//! not policed: a custom DH pattern named after a standard one with other
//! tokens compiles, and claims on the wire to be what it is not — choose an
//! unused name (Noise §8 names deferred and PSK variants systematically).
//!
//! Only *surface* syntax is validated here (unknown tokens, misplaced
//! separators, duplicate tokens within a message, the token family and the
//! wire name). Noise §7.3 validity —
//! every DH operating on transmitted keys, the cipher ending keyed — is
//! deliberately **not** re-implemented: the generated code asserts
//! `hiss`'s type-level `WellFormed` guard, so those errors surface at
//! the macro invocation with the diagnostics `hiss` already provides. The
//! additional rules for KEM patterns live in `codegen::kem`.

use proc_macro2::Span;
use syn::parse::{Parse, ParseStream};
use syn::{Attribute, Ident, LitInt, LitStr, Path, Token, Visibility, braced, bracketed};

/// One Noise token, with the span of the identifier that named it.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Tok {
    E,
    S,
    Ee,
    Es,
    Se,
    Ss,
    Psk,
    Ekem,
    Skem,
}

/// The key-agreement family of a pattern, decided by its tokens.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Family {
    /// Built from `ee`/`es`/`se`/`ss` (or from none of the DH or KEM
    /// tokens at all): a classical Noise pattern over a DH curve.
    Dh,
    /// Built from `ekem`/`skem`: a PQNoise pattern over a KEM.
    Kem,
}

impl Tok {
    fn from_ident(ident: &Ident) -> syn::Result<Self> {
        match ident.to_string().as_str() {
            "e" => Ok(Tok::E),
            "s" => Ok(Tok::S),
            "ee" => Ok(Tok::Ee),
            "es" => Ok(Tok::Es),
            "se" => Ok(Tok::Se),
            "ss" => Ok(Tok::Ss),
            "psk" => Ok(Tok::Psk),
            "ekem" => Ok(Tok::Ekem),
            "skem" => Ok(Tok::Skem),
            other => Err(syn::Error::new(
                ident.span(),
                format!(
                    "unknown Noise token `{other}`; expected one of \
                     `e`, `s`, `ee`, `es`, `se`, `ss`, `psk`, `ekem`, `skem`"
                ),
            )),
        }
    }

    /// The token as written in Noise notation (`es`, `psk`, …).
    pub(crate) fn noise_name(self) -> &'static str {
        match self {
            Tok::E => "e",
            Tok::S => "s",
            Tok::Ee => "ee",
            Tok::Es => "es",
            Tok::Se => "se",
            Tok::Ss => "ss",
            Tok::Psk => "psk",
            Tok::Ekem => "ekem",
            Tok::Skem => "skem",
        }
    }

    /// The `hiss::noise` marker type name (`Es`, `Psk`, …).
    pub(crate) fn type_name(self) -> &'static str {
        match self {
            Tok::E => "E",
            Tok::S => "S",
            Tok::Ee => "Ee",
            Tok::Es => "Es",
            Tok::Se => "Se",
            Tok::Ss => "Ss",
            Tok::Psk => "Psk",
            Tok::Ekem => "Ekem",
            Tok::Skem => "Skem",
        }
    }

    /// The token's family, if it belongs to one (`e`, `s` and `psk` do
    /// not).
    pub(crate) fn family(self) -> Option<Family> {
        match self {
            Tok::Ee | Tok::Es | Tok::Se | Tok::Ss => Some(Family::Dh),
            Tok::Ekem | Tok::Skem => Some(Family::Kem),
            Tok::E | Tok::S | Tok::Psk => None,
        }
    }
}

/// Message direction. `->` is initiator-to-responder.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Dir {
    ToResponder,
    ToInitiator,
}

impl Dir {
    /// The arrow as written in Noise notation.
    pub(crate) fn arrow(self) -> &'static str {
        match self {
            Dir::ToResponder => "->",
            Dir::ToInitiator => "<-",
        }
    }
}

/// A declared application payload: the `[N]` bracket suffix on a
/// handshake message line, with the span of the length literal for
/// diagnostics.
#[derive(Clone, Copy)]
pub(crate) struct Payload {
    pub(crate) len: usize,
    pub(crate) span: Span,
}

/// One pre-message or handshake message line: an arrow, its tokens, and
/// an optional application-payload declaration (never set on a
/// pre-message — the parser rejects that).
pub(crate) struct Line {
    pub(crate) dir: Dir,
    pub(crate) tokens: Vec<(Tok, Span)>,
    pub(crate) payload: Option<Payload>,
}

/// The PQNoise patterns hiss ships (`hiss::noise::pattern::pq`), by wire
/// name, in [`pattern_shape`]'s notation. hiss defines the `pq` namespace,
/// so a custom KEM pattern may not reuse one of these names for different
/// tokens. The shipped markers are themselves `noise!` invocations under
/// these names, so an entry that drifts from its marker fails hiss's build.
pub(crate) const SHIPPED_PQ: &[(&str, &str)] = &[
    ("pqN", "<- s ... -> skem"),
    ("pqNN", "-> e <- ekem"),
    ("pqNK", "<- s ... -> skem, e <- ekem"),
    ("pqNX", "-> e <- ekem, s -> skem"),
    ("pqKN", "-> s ... -> e <- ekem, skem"),
    ("pqKK", "-> s <- s ... -> skem, e <- ekem, skem"),
    ("pqKX", "-> s ... -> e <- ekem, skem, s -> skem"),
    ("pqXN", "-> e <- ekem -> s <- skem"),
    ("pqXK", "<- s ... -> skem, e <- ekem -> s <- skem"),
    ("pqXX", "-> e <- ekem, s -> skem, s <- skem"),
    ("pqIN", "-> e, s <- ekem, skem"),
    ("pqIK", "<- s ... -> skem, e, s <- ekem, skem"),
    ("pqIX", "-> e, s <- ekem, skem, s -> skem"),
    ("pqIKpsk1", "<- s ... -> skem, e, s, psk <- ekem, skem"),
];

/// A KEM pattern under the wire name of a pattern hiss ships must have that
/// pattern's tokens. Run after the KEM validity rules, so a pattern that
/// breaks one is told which rule rather than that its name is taken.
pub(crate) fn check_shipped_name(input: &NoiseInput) -> syn::Result<()> {
    let wire_name = input.wire_name();
    let shape = pattern_shape(&input.pre_messages, &input.messages);
    match SHIPPED_PQ.iter().find(|(n, _)| *n == wire_name) {
        Some((_, shipped)) if shape != *shipped => Err(syn::Error::new(
            input.wire.as_ref().map_or(input.name.span(), LitStr::span),
            format!(
                "`{wire_name}` is the wire name of a PQNoise pattern hiss ships \
                 (`{shipped}`), but this pattern is `{shape}`: the protocol name \
                 would claim one handshake and run another, and interoperate with \
                 no implementation of `{wire_name}`. Rename it, or write the \
                 shipped pattern's tokens (payload lengths may differ)"
            ),
        )),
        _ => Ok(()),
    }
}

/// A pattern's tokens on one line, payload lengths dropped:
/// `<- s ... -> skem, e, s <- ekem, skem`.
pub(crate) fn pattern_shape(pre_messages: &[Line], messages: &[Line]) -> String {
    let line = |l: &Line| {
        let tokens: Vec<_> = l.tokens.iter().map(|(t, _)| t.noise_name()).collect();
        format!("{} {}", l.dir.arrow(), tokens.join(", "))
    };
    let mut parts: Vec<String> = pre_messages.iter().map(line).collect();
    if !pre_messages.is_empty() {
        parts.push("...".to_string());
    }
    parts.extend(messages.iter().map(line));
    parts.join(" ")
}

impl Line {
    /// Render the line in this DSL's notation, e.g.
    /// `-> e, es, s, ss, psk` or `-> e, es, s, ss [12]`.
    pub(crate) fn render(&self) -> String {
        let tokens = self
            .tokens
            .iter()
            .map(|(t, _)| t.noise_name())
            .collect::<Vec<_>>()
            .join(", ");
        match self.payload {
            Some(payload) => format!("{} {} [{}]", self.dir.arrow(), tokens, payload.len),
            None => format!("{} {}", self.dir.arrow(), tokens),
        }
    }
}

/// The suite a handshake is pinned to — the DH curve, AEAD cipher, and
/// hash named between angle brackets. When absent, the invocation is in
/// *marker mode*: only the pattern marker (and its `Pattern` impl) is
/// generated, no state machines.
pub(crate) struct Suite {
    pub(crate) curve: Path,
    pub(crate) cipher: Path,
    pub(crate) hash: Path,
}

/// The fully parsed `noise!` invocation.
pub(crate) struct NoiseInput {
    pub(crate) attrs: Vec<Attribute>,
    pub(crate) vis: Visibility,
    pub(crate) name: Ident,
    /// The explicit wire name (`as "pqIK"`), if given.
    pub(crate) wire: Option<LitStr>,
    /// DH or KEM, from the tokens.
    pub(crate) family: Family,
    pub(crate) suite: Option<Suite>,
    pub(crate) pre_messages: Vec<Line>,
    pub(crate) messages: Vec<Line>,
}

impl NoiseInput {
    /// The pattern's name on the wire — the `Pattern::NAME` mixed into the
    /// protocol name: the explicit `as "…"` name, or else the identifier.
    pub(crate) fn wire_name(&self) -> String {
        match &self.wire {
            Some(lit) => lit.value(),
            None => self.name.to_string(),
        }
    }

    /// Whether any handshake message carries a `psk` token.
    pub(crate) fn has_psk(&self) -> bool {
        self.messages
            .iter()
            .any(|m| m.tokens.iter().any(|(t, _)| *t == Tok::Psk))
    }
}

impl Parse for NoiseInput {
    fn parse(input: ParseStream<'_>) -> syn::Result<Self> {
        let attrs = input.call(Attribute::parse_outer)?;
        let vis: Visibility = input.parse()?;
        let name: Ident = input.parse()?;

        let wire = if input.peek(Token![as]) {
            input.parse::<Token![as]>()?;
            let lit: LitStr = input.parse()?;
            let value = lit.value();
            if value.is_empty() || !value.bytes().all(|b| b.is_ascii_alphanumeric()) {
                return Err(syn::Error::new(
                    lit.span(),
                    "a pattern's wire name must be non-empty ASCII letters and digits, \
                     e.g. `as \"pqIK\"`: it becomes part of the Noise protocol name",
                ));
            }
            Some(lit)
        } else {
            None
        };

        let suite = if input.peek(Token![<]) {
            input.parse::<Token![<]>()?;
            let curve: Path = input.parse()?;
            input.parse::<Token![,]>()?;
            let cipher: Path = input.parse()?;
            input.parse::<Token![,]>()?;
            let hash: Path = input.parse()?;
            input.parse::<Token![>]>()?;
            Some(Suite {
                curve,
                cipher,
                hash,
            })
        } else {
            None
        };

        let content;
        braced!(content in input);

        let mut pre_messages: Vec<Line> = Vec::new();
        let mut messages: Vec<Line> = Vec::new();
        let mut seen_separator = false;

        while !content.is_empty() {
            if content.peek(Token![...]) {
                let sep: Token![...] = content.parse()?;
                if seen_separator {
                    return Err(syn::Error::new(
                        sep.spans[0],
                        "the `...` pre-message separator may appear only once",
                    ));
                }
                seen_separator = true;
                pre_messages = std::mem::take(&mut messages);
                continue;
            }

            let dir = if content.peek(Token![->]) {
                content.parse::<Token![->]>()?;
                Dir::ToResponder
            } else if content.peek(Token![<]) {
                content.parse::<Token![<]>()?;
                content.parse::<Token![-]>()?;
                Dir::ToInitiator
            } else {
                return Err(content.error("expected `->`, `<-`, or `...`"));
            };

            let mut tokens: Vec<(Tok, Span)> = Vec::new();
            loop {
                let ident: Ident = content.parse()?;
                let tok = Tok::from_ident(&ident)?;
                if tokens.iter().any(|(t, _)| *t == tok) {
                    return Err(syn::Error::new(
                        ident.span(),
                        format!(
                            "token `{}` appears twice in the same message",
                            tok.noise_name()
                        ),
                    ));
                }
                tokens.push((tok, ident.span()));
                if content.peek(Token![,]) {
                    content.parse::<Token![,]>()?;
                } else {
                    break;
                }
            }

            let payload = if content.peek(syn::token::Bracket) {
                let inside;
                bracketed!(inside in content);
                let lit: LitInt = inside.parse()?;
                if !inside.is_empty() {
                    return Err(inside.error("expected a single payload length, e.g. `[12]`"));
                }
                let len: usize = lit.base10_parse()?;
                if len == 0 {
                    return Err(syn::Error::new(
                        lit.span(),
                        "a `[0]` payload declares nothing; omit the suffix instead",
                    ));
                }
                Some(Payload {
                    len,
                    span: lit.span(),
                })
            } else {
                None
            };

            messages.push(Line {
                dir,
                tokens,
                payload,
            });
        }

        if messages.is_empty() {
            return Err(syn::Error::new(
                name.span(),
                "a Noise pattern needs at least one handshake message after `...`",
            ));
        }

        for line in &pre_messages {
            if let Some(payload) = line.payload {
                return Err(syn::Error::new(
                    payload.span,
                    "a pre-message conveys no wire message, so it cannot carry a payload; \
                     move the `[N]` suffix onto a handshake message after `...`",
                ));
            }
            for (tok, span) in &line.tokens {
                if *tok != Tok::S {
                    return Err(syn::Error::new(
                        *span,
                        format!(
                            "only `s` pre-messages are supported, found `{}`",
                            tok.noise_name()
                        ),
                    ));
                }
            }
        }

        // The initiator's pre-message comes first (Noise §7.1, §5.3). The
        // generated constructors hash pre-message keys, and take them as
        // arguments, in the order the lines are written, and Noise fixes
        // that order, so the other spelling would be a handshake hash no
        // other implementation of the pattern computes. Rejected rather
        // than reordered: a pattern reads the way it runs.
        if let Some(first_responder) = pre_messages
            .iter()
            .position(|line| line.dir == Dir::ToInitiator)
            && let Some(late) = pre_messages[first_responder..]
                .iter()
                .find(|line| line.dir == Dir::ToResponder)
        {
            return Err(syn::Error::new(
                late.tokens[0].1,
                "the initiator's pre-message (`->`) must be written before the responder's \
                 (`<-`). Noise §7.1: \"If both parties have a pre-message, the initiator's is \
                 listed first, and hashed first.\" Move this line above the `<-` one",
            ));
        }

        // Marker mode (no suite) generates only the pattern marker — no
        // state machines, no wire-size consts — so a declared payload
        // would be silently dropped. Reject it rather than ignore it.
        if suite.is_none()
            && let Some(payload) = messages.iter().find_map(|line| line.payload)
        {
            return Err(syn::Error::new(
                payload.span,
                "a payload suffix requires a suite (`Name<Curve, Cipher, Hash>`): \
                 a marker-mode pattern generates no handshake messages to carry it",
            ));
        }

        // One family per pattern: the first DH token and the first KEM
        // token cannot both exist. Reported at whichever comes second.
        let mut first_dh: Option<(Tok, Span)> = None;
        let mut first_kem: Option<(Tok, Span)> = None;
        for (tok, span) in messages.iter().flat_map(|line| line.tokens.iter()) {
            match tok.family() {
                Some(Family::Dh) => {
                    if let Some((kem, _)) = first_kem {
                        return Err(mixed_families(*tok, kem, *span));
                    }
                    first_dh.get_or_insert((*tok, *span));
                }
                Some(Family::Kem) => {
                    if let Some((dh, _)) = first_dh {
                        return Err(mixed_families(dh, *tok, *span));
                    }
                    first_kem.get_or_insert((*tok, *span));
                }
                None => {}
            }
        }
        let family = if first_kem.is_some() {
            Family::Kem
        } else {
            Family::Dh
        };

        // The `pq` prefix marks a PQNoise pattern on the wire, in both
        // directions.
        let wire_name = match &wire {
            Some(lit) => lit.value(),
            None => name.to_string(),
        };
        let wire_span = wire.as_ref().map_or(name.span(), LitStr::span);
        match family {
            Family::Kem if !wire_name.starts_with("pq") => {
                let hint = match &wire {
                    Some(_) => format!("e.g. `as \"pq{wire_name}\"`"),
                    None => format!("e.g. `{name} as \"pq{wire_name}\"`"),
                };
                return Err(syn::Error::new(
                    wire_span,
                    format!(
                        "a KEM pattern's wire name must start with `pq` (PQNoise names \
                         are `Noise_pq<PATTERN>_…`), found `{wire_name}`; give it \
                         explicitly, {hint}"
                    ),
                ));
            }
            Family::Kem
                if !wire_name[2..]
                    .chars()
                    .next()
                    .is_some_and(|c| c.is_ascii_uppercase()) =>
            {
                return Err(syn::Error::new(
                    wire_span,
                    format!(
                        "a KEM pattern's wire name is `pq` followed by the pattern's \
                         name, which starts with an uppercase letter as Noise pattern \
                         names do (e.g. `as \"pqIK\"`); found `{wire_name}`"
                    ),
                ));
            }
            Family::Dh if wire_name.starts_with("pq") => {
                return Err(syn::Error::new(
                    wire_span,
                    format!(
                        "a `pq` wire name marks a PQNoise (KEM) pattern, but `{wire_name}` \
                         uses no `ekem`/`skem` token; rename it, or write it with KEM tokens"
                    ),
                ));
            }
            _ => {}
        }

        Ok(NoiseInput {
            attrs,
            vis,
            name,
            wire,
            family,
            suite,
            pre_messages,
            messages,
        })
    }
}

/// The error for a pattern that mixes a DH token with a KEM token.
fn mixed_families(dh: Tok, kem: Tok, span: Span) -> syn::Error {
    syn::Error::new(
        span,
        format!(
            "pattern mixes DH token `{}` with KEM token `{}`: a pattern is either a \
             Diffie–Hellman pattern (`ee`, `es`, `se`, `ss`) or a PQNoise pattern \
             (`ekem`, `skem`), never both",
            dh.noise_name(),
            kem.noise_name()
        ),
    )
}
