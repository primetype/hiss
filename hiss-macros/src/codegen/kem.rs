//! PQNoise (KEM) patterns: hiss's validity rules for them, and their
//! suite-mode code generation.
//!
//! A pattern built from `ekem`/`skem` is checked here against the rules of
//! hiss's PQNoise specification (`docs/pqnoise.md` in the `hiss` crate,
//! which the generated docs link as [`PQNOISE_SPEC`]), in both marker and
//! suite mode, before anything is generated:
//!
//! * **alternation** — messages alternate, starting with the initiator
//!   (the reading of Noise §7.1 notation every PQNoise pattern follows);
//! * **rule 1** — `ekem` needs the receiver's `e` from an earlier
//!   message, `skem` the receiver's static (pre-message or earlier `s`);
//!   checked again at type level by `WellFormed`, here for a spanned
//!   message;
//! * **rule 3** — each party sends its `e` and its `s` at most once
//!   (pre-messages included), and at most one `ekem` per ephemeral;
//! * **rule 4** — every static is the target of an `skem` from the other
//!   party, or it can never be authenticated;
//! * **rule 5** — own freshness: a party never encrypts (an `s`, an
//!   `skem` ciphertext, a payload) under a keyed cipher, and never
//!   completes holding a send cipher, before it has mixed fresh material
//!   of its own;
//! * **rule 6** — in-message order `ekem`, `skem`, then `e`/`s` (`psk`
//!   anywhere).
//!
//! (Rule 2, one family per pattern, and rule 7, the `pq` prefix, are the
//! parser's; rule 8, the 65535-byte message cap, is a const assertion in
//! suite mode.)
//!
//! Suite mode then generates the same shape of state machine as for a DH
//! pattern — one state and one method per message per role — with the
//! deferred authentication of a KEM handshake in the types: a peer static
//! known but not yet proven is only reachable as `Claimed`; payloads read
//! from such a peer are `Claimed`; a role whose last step leaves its peer
//! unproven completes into a `PendingTransport`; a one-way pattern's
//! sender gets a `TransportSend` and its recipient a `TransportRecv`.

use proc_macro2::{Span, TokenStream};
use quote::{format_ident, quote};
use syn::Path;

use super::{
    Ctx, PUBLIC_KEY_RECEIVING, PUBLIC_KEY_SENDING, Role, SKETCH_NOTE, TailKey, doctest_suite_path,
    gen_pattern_impl, gen_protocol_impl, gen_size_cap, gen_sizes, gen_state_struct, has_tok,
    intro_ident, intro_split, method_ident, pattern_diagram, premessage_params, psk_after_s,
    psk_at_complete, static_keying_note, tail_keying, verify_on_read, walkthrough_hook, with_ident,
};
use crate::parse::{Dir, Line, NoiseInput, Suite, Tok};

/// hiss's PQNoise specification, as a Markdown link for the generated docs.
/// The file sits in the `hiss` repository and package but not in its
/// rustdoc, so a reader on docs.rs needs a URL to reach it.
const PQNOISE_SPEC: &str =
    "[`docs/pqnoise.md`](https://github.com/primetype/hiss/blob/main/docs/pqnoise.md)";

// ═══════════════════════════════════════════════════════════════
//  Roles and the per-role flow of a KEM pattern
// ═══════════════════════════════════════════════════════════════

/// The arrow a role's pre-message (or message) is written with.
fn arrow_of(role: Role) -> &'static str {
    role.send_dir().arrow()
}

/// Where a message sits, for diagnostics: "msg 2 (`<-`)".
fn at(msg: usize, line: &Line) -> String {
    format!("msg {} (`{}`)", msg + 1, line.dir.arrow())
}

/// The last token's span — where a diagnostic about the message as a whole
/// (its payload) points.
fn tail_span(line: &Line) -> Span {
    line.tokens
        .last()
        .map(|(_, span)| *span)
        .expect("a message has tokens")
}

/// Whether `role` holds a static key in this pattern, and where it is
/// revealed: `Some(None)` for a pre-message, `Some(Some(msg))` for an `s`
/// in message `msg`.
fn static_source(input: &NoiseInput, role: Role) -> Option<(Option<usize>, Span)> {
    for line in &input.pre_messages {
        if Role::writer_of(line) == role
            && let Some((_, span)) = line.tokens.iter().find(|(t, _)| *t == Tok::S)
        {
            return Some((None, *span));
        }
    }
    for (msg, line) in input.messages.iter().enumerate() {
        if Role::writer_of(line) == role
            && let Some((_, span)) = line.tokens.iter().find(|(t, _)| *t == Tok::S)
        {
            return Some((Some(msg), *span));
        }
    }
    None
}

/// The first message in which `role` sends an `skem` (to its peer's
/// static).
fn first_skem(input: &NoiseInput, role: Role) -> Option<usize> {
    input
        .messages
        .iter()
        .enumerate()
        .find(|(_, line)| Role::writer_of(line) == role && has_tok(line, Tok::Skem))
        .map(|(msg, _)| msg)
}

/// What a role knows of its peer's static key at some point.
#[derive(Clone, Copy, PartialEq, Eq)]
enum PeerStatic {
    /// No peer static (yet): anonymous peer, or not revealed so far.
    Unknown,
    /// Known — pre-shared or read — but the peer has not yet proven it.
    Claimed,
    /// Proven: the peer has sent under a key that depends on our `skem`
    /// to it.
    Confirmed,
}

/// How a role's last handshake step completes.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Completion {
    /// A full `Transport`: the peer's static (if any) is proven.
    Transport,
    /// A `PendingTransport`: the peer's static is still a claim.
    Pending,
    /// One-way sender: a send-only `TransportSend`.
    SendOnly,
    /// One-way recipient: a receive-only `TransportRecv`.
    RecvOnly,
}

/// A KEM pattern's confirmation analysis (the "confirmation fold").
struct Flow {
    /// One message, initiator to responder.
    one_way: bool,
}

impl Flow {
    fn new(input: &NoiseInput) -> Self {
        Self {
            one_way: input.messages.len() == 1,
        }
    }

    /// What `role` knows of its peer's static key **before** message
    /// `state` (`state == n` is after the handshake).
    ///
    /// A peer static is confirmed once the peer has sent a message after
    /// `role`'s first `skem` to it: that message's tag is under a key only
    /// the holder of the static's private half can derive.
    fn peer_static(input: &NoiseInput, role: Role, state: usize) -> PeerStatic {
        let other = role.peer();
        let known = match static_source(input, other) {
            None => false,
            Some((None, _)) => true,
            Some((Some(msg), _)) => msg < state,
        };
        if !known {
            return PeerStatic::Unknown;
        }
        let confirmed = first_skem(input, role).is_some_and(|skem| {
            input.messages[..state]
                .iter()
                .enumerate()
                .any(|(msg, line)| msg > skem && Role::writer_of(line) == other)
        });
        if confirmed {
            PeerStatic::Confirmed
        } else {
            PeerStatic::Claimed
        }
    }

    /// Whether the payload of message `msg` is returned `Claimed` to its
    /// reader: the reader knows a static key for the sender (pre-shared,
    /// read earlier, or read in this very message) and has not yet sent an
    /// `skem` to it before this message — so nothing in it proves the
    /// sender holds that key.
    fn claimed_payload(input: &NoiseInput, msg: usize) -> bool {
        let line = &input.messages[msg];
        let sender = Role::writer_of(line);
        let reader = sender.peer();
        let known = match static_source(input, sender) {
            None => false,
            Some((None, _)) => true,
            Some((Some(at), _)) => at <= msg,
        };
        known && !first_skem(input, reader).is_some_and(|skem| skem < msg)
    }

    /// Where `role` first learns that its peer holds the static key: the
    /// first handshake message the peer writes after `role`'s first `skem`
    /// to it (`Some(msg)`), or `None` when the handshake has no such message
    /// and the proof is the peer's first transport record — the case in
    /// which `role` completes into a `PendingTransport`. The same rule as
    /// [`peer_static`](Self::peer_static), located rather than tested.
    fn proof_message(input: &NoiseInput, role: Role) -> Option<usize> {
        let skem = first_skem(input, role)?;
        let other = role.peer();
        input
            .messages
            .iter()
            .enumerate()
            .find(|(msg, line)| *msg > skem && Role::writer_of(line) == other)
            .map(|(msg, _)| msg)
    }

    /// The phrase naming where `role`'s claimed peer static is proven, for
    /// a doc sentence "…proven only when the peer sends under a key that
    /// depends on our `skem` to it — for this pattern, {phrase}".
    fn proof_point(input: &NoiseInput, role: Role) -> String {
        match Self::proof_message(input, role) {
            Some(msg) if msg + 1 == input.messages.len() => format!(
                "its handshake message {n}, which `read_message_{n}` verifies; the \
                 handshake then completes into a `Transport` with the key proven",
                n = msg + 1
            ),
            Some(msg) => format!(
                "its handshake message {n}, which `read_message_{n}` verifies \
                 before the handshake goes on",
                n = msg + 1
            ),
            None => "its first transport record, which the `PendingTransport` this \
                     handshake completes into checks in `confirm()`"
                .to_string(),
        }
    }

    /// How the reader of message `msg` releases that message's `Claimed`
    /// payload, as the end of a sentence "…releases it {phrase}". The
    /// reader's own completion decides which `Transport` vouches: the one a
    /// pending reader's `confirm` returns, or the one the handshake
    /// completes into. Either way before any `split` or `into_datagram`,
    /// which consume the `Transport`: neither the split nor the datagram
    /// halves have a `vouch`.
    fn claim_release(&self, input: &NoiseInput, msg: usize) -> &'static str {
        let reader = Role::writer_of(&input.messages[msg]).peer();
        match self.completion(input, reader) {
            Completion::Pending => {
                "with `vouch` on the `Transport` that `PendingTransport::confirm` \
                 returns, before any `split` or `into_datagram` (neither the split \
                 nor the datagram halves can vouch)"
            }
            // A one-way role never holds a claimed payload (rule 4 makes every
            // static the target of an `skem`, which a one-way recipient cannot
            // send); it shares the `Transport` wording rather than a panic.
            Completion::Transport | Completion::SendOnly | Completion::RecvOnly => {
                "with the `Transport`'s `vouch` once the handshake completes, before \
                 any `split` or `into_datagram` (neither the split nor the datagram \
                 halves can vouch)"
            }
        }
    }

    fn completion(&self, input: &NoiseInput, role: Role) -> Completion {
        if self.one_way {
            return match role {
                Role::Initiator => Completion::SendOnly,
                Role::Responder => Completion::RecvOnly,
            };
        }
        match Self::peer_static(input, role, input.messages.len()) {
            PeerStatic::Claimed => Completion::Pending,
            PeerStatic::Unknown | PeerStatic::Confirmed => Completion::Transport,
        }
    }
}

// ═══════════════════════════════════════════════════════════════
//  Validity rules
// ═══════════════════════════════════════════════════════════════

/// Check a KEM pattern against hiss's PQNoise rules (see the module
/// docs). Runs in marker and suite mode alike.
pub(super) fn check_rules(input: &NoiseInput) -> syn::Result<()> {
    let messages = &input.messages;

    // Alternation (Noise §7.1 notation): ->, <-, ->, …
    for (msg, line) in messages.iter().enumerate() {
        let expected = if msg % 2 == 0 {
            Dir::ToResponder
        } else {
            Dir::ToInitiator
        };
        if line.dir != expected {
            return Err(syn::Error::new(
                line.tokens[0].1,
                format!(
                    "{}: PQNoise handshake messages alternate, starting with the \
                     initiator (`->`, `<-`, `->`, …); this message must be `{}`",
                    at(msg, line),
                    expected.arrow()
                ),
            ));
        }
    }

    // Rule 3, first half (Noise §7.3 rule 2): each party sends its `e` and
    // its `s` at most once, pre-messages included. Checked first, so a
    // re-sent key is named as such rather than reported through its
    // consequences (a second `ekem`, a static with two sources).
    let mut sent_at: [[Option<Option<usize>>; 2]; 2] = [[None; 2]; 2];
    let lines = input
        .pre_messages
        .iter()
        .map(|line| (None, line))
        .chain(messages.iter().enumerate().map(|(m, line)| (Some(m), line)));
    for (msg, line) in lines {
        let w = Role::writer_of(line);
        for (tok, span) in &line.tokens {
            let (slot, name) = match tok {
                Tok::E => (0, "ephemeral key `e`"),
                Tok::S => (1, "static key `s`"),
                _ => continue,
            };
            let place = |m: Option<usize>| match m {
                None => "a pre-message".to_string(),
                Some(m) => format!("msg {}", m + 1),
            };
            if let Some(first) = sent_at[w.idx()][slot] {
                // The parser already rejects a key twice in one message, so
                // only two pre-message lines can repeat at the same place.
                let repeat = match (first, msg) {
                    (None, None) => "twice in the pre-messages".to_string(),
                    (a, b) => format!("again at {}, after {}", place(b), place(a)),
                };
                return Err(syn::Error::new(
                    *span,
                    format!(
                        "the {} sends its {name} {repeat}: a party sends each of its \
                         keys at most once per handshake, pre-messages included \
                         (Noise §7.3 rule 2)",
                        w.word(),
                    ),
                ));
            }
            sent_at[w.idx()][slot] = Some(msg);
        }
    }

    // Rule 1 (structural): `ekem` needs the receiver's `e` from an earlier
    // message; `skem` needs the receiver's static.
    let mut e_sent = [false; 2];
    let mut s_known = [false; 2];
    for line in &input.pre_messages {
        if has_tok(line, Tok::S) {
            s_known[Role::writer_of(line).idx()] = true;
        }
    }
    for (msg, line) in messages.iter().enumerate() {
        let w = Role::writer_of(line);
        let r = w.peer();
        for (tok, span) in &line.tokens {
            match tok {
                Tok::Ekem if !e_sent[r.idx()] => {
                    return Err(syn::Error::new(
                        *span,
                        format!(
                            "`ekem` at {}: the {} has sent no `e` to encapsulate to; \
                             `ekem` needs the receiver's ephemeral key from an earlier \
                             message",
                            at(msg, line),
                            r.word()
                        ),
                    ));
                }
                Tok::Skem if !s_known[r.idx()] => {
                    return Err(syn::Error::new(
                        *span,
                        format!(
                            "`skem` at {}: the {} has no static key yet; add `{} s` as a \
                             pre-message or have the {} send `s` earlier",
                            at(msg, line),
                            r.word(),
                            arrow_of(r),
                            r.word()
                        ),
                    ));
                }
                _ => {}
            }
        }
        // Keys a message reveals are usable from the next message on.
        if has_tok(line, Tok::E) {
            e_sent[w.idx()] = true;
        }
        if has_tok(line, Tok::S) {
            s_known[w.idx()] = true;
        }
    }

    // Rule 6: in-message order `ekem` < `skem` < `e`/`s`; `psk` ignored.
    let rank = |tok: Tok| match tok {
        Tok::Ekem => Some(0),
        Tok::Skem => Some(1),
        Tok::E | Tok::S => Some(2),
        _ => None,
    };
    for (msg, line) in messages.iter().enumerate() {
        let mut highest: Option<(u8, Tok)> = None;
        for (tok, span) in &line.tokens {
            let Some(r) = rank(*tok) else { continue };
            if let Some((h, before)) = highest
                && r < h
            {
                return Err(syn::Error::new(
                    *span,
                    format!(
                        "`{}` after `{}` in {}: PQNoise orders a message's tokens \
                         `ekem`, `skem`, then `e`/`s` (`psk` may sit anywhere)",
                        tok.noise_name(),
                        before.noise_name(),
                        at(msg, line)
                    ),
                ));
            }
            if highest.is_none_or(|(h, _)| r > h) {
                highest = Some((r, *tok));
            }
        }
    }

    // Rule 3: at most one `ekem` per ephemeral (single use, SP 800-227
    // §4.2).
    let mut ekem_at: [Option<usize>; 2] = [None, None];
    for (msg, line) in messages.iter().enumerate() {
        let target = Role::writer_of(line).peer();
        if let Some((_, span)) = line.tokens.iter().find(|(t, _)| *t == Tok::Ekem) {
            if let Some(first) = ekem_at[target.idx()] {
                return Err(syn::Error::new(
                    *span,
                    format!(
                        "`ekem` at {} targets the {}'s `e`, which already received an \
                         `ekem` at msg {}: an ephemeral KEM key is decapsulated once \
                         and destroyed",
                        at(msg, line),
                        target.word(),
                        first + 1
                    ),
                ));
            }
            ekem_at[target.idx()] = Some(msg);
        }
    }

    // Rule 5: own freshness before every encryption, and at Split.
    let has_psk = input.has_psk();
    let mut keyed = false;
    let mut fresh = [false; 2];
    let violation = |role: Role, what: &str, msg: usize, line: &Line, fix: &str| {
        format!(
            "{}: the {} encrypts {what} under keys carrying none of its own fresh \
             material (no `ekem`/`skem` it encapsulated, no `ekem` to its own `e`{}): \
             the {} alone determines that key, so a replayed message would reuse key \
             and nonce. {fix}",
            at(msg, line),
            role.word(),
            if has_psk {
                ", no `e` of its own mixed by the psk"
            } else {
                ""
            },
            role.peer().word(),
        )
    };
    for (msg, line) in messages.iter().enumerate() {
        let w = Role::writer_of(line);
        let r = w.peer();
        for (tok, span) in &line.tokens {
            match tok {
                Tok::E => {
                    if has_psk {
                        keyed = true;
                        fresh[w.idx()] = true;
                    }
                }
                Tok::S => {
                    if keyed && !fresh[w.idx()] {
                        return Err(syn::Error::new(
                            *span,
                            violation(
                                w,
                                "its static key `s`",
                                msg,
                                line,
                                "Mix fresh material of its own before `s`: an `ekem` or \
                                 `skem` it encapsulates, an `ekem` to its own `e`, or, in \
                                 a pattern with a `psk`, its own `e`.",
                            ),
                        ));
                    }
                }
                Tok::Ekem => {
                    keyed = true;
                    fresh[w.idx()] = true;
                    // The receiver decapsulates with its own ephemeral.
                    fresh[r.idx()] = true;
                }
                Tok::Skem => {
                    if keyed && !fresh[w.idx()] {
                        return Err(syn::Error::new(
                            *span,
                            violation(
                                w,
                                "its `skem` ciphertext",
                                msg,
                                line,
                                "An `skem` does not cover its own ciphertext, which is \
                                 encrypted before its secret is mixed: mix fresh material \
                                 of its own first (an `ekem` to its own `e`, or its own \
                                 `e` before a `psk`), or move the `psk` after the `skem`.",
                            ),
                        ));
                    }
                    keyed = true;
                    fresh[w.idx()] = true;
                }
                Tok::Psk => keyed = true,
                Tok::Ee | Tok::Es | Tok::Se | Tok::Ss => {
                    unreachable!("the parser rejects DH tokens in a KEM pattern")
                }
            }
        }
        if keyed && !fresh[w.idx()] {
            let fix = if e_sent_before(input, r, msg) {
                format!(
                    "Add `ekem` (to the {}'s `e`) or `skem` before the payload.",
                    r.word()
                )
            } else {
                "Add an `skem` before the payload.".to_string()
            };
            return Err(syn::Error::new(
                tail_span(line),
                violation(w, "its payload", msg, line, &fix),
            ));
        }
    }
    let one_way = messages.len() == 1;
    for role in [Role::Initiator, Role::Responder] {
        if one_way && role == Role::Responder {
            // A one-way recipient holds no send cipher.
            continue;
        }
        if !fresh[role.idx()] {
            return Err(syn::Error::new(
                input.name.span(),
                format!(
                    "the {} completes the handshake with a send cipher derived from no \
                     fresh material of its own (no `ekem`/`skem` it encapsulated, no \
                     `ekem` to its own `e`): the {} alone determines its transport keys, \
                     so a repeated or replayed peer message would reuse key and nonce",
                    role.word(),
                    role.peer().word()
                ),
            ));
        }
    }

    // Rule 4: every static is the target of an `skem` from the other party.
    for role in [Role::Initiator, Role::Responder] {
        if let Some((source, span)) = static_source(input, role)
            && first_skem(input, role.peer()).is_none()
        {
            let where_ = match source {
                None => "pre-message".to_string(),
                Some(msg) => format!("msg {}", msg + 1),
            };
            return Err(syn::Error::new(
                span,
                format!(
                    "the {}'s `s` ({where_}) is never the target of an `skem`, so the {} \
                     can never prove it holds the private key: add `skem` to a later \
                     message from the {}",
                    role.word(),
                    role.word(),
                    role.peer().word()
                ),
            ));
        }
    }

    Ok(())
}

/// Whether `role` sent an `e` in a message before `msg`.
fn e_sent_before(input: &NoiseInput, role: Role, msg: usize) -> bool {
    input.messages[..msg]
        .iter()
        .any(|line| Role::writer_of(line) == role && has_tok(line, Tok::E))
}

// ═══════════════════════════════════════════════════════════════
//  Marker mode
// ═══════════════════════════════════════════════════════════════

/// The generated doc text of a KEM pattern marker.
pub(super) fn marker_doc(input: &NoiseInput, diagram: &str) -> String {
    format!(
        "\n\n```text\n{diagram}```\n\nSuite-generic PQNoise (key-encapsulation) \
         pattern marker, wire name `{}`: combine it with a concrete suite through \
         `Noise<P, Cu, Ci, H>` over an ML-KEM parameter set, or define a \
         suite-pinned handshake with its own sans-io state machine by invoking \
         `noise!` with a suite (e.g. `noise! {{ pub PqXX as \"pqXX\"<MlKem768, \
         ChaChaPoly, Sha512> {{ … }} }}`). The rules this pattern satisfies, and \
         what each step authenticates, are in hiss's {PQNOISE_SPEC}.",
        input.wire_name()
    )
}

// ═══════════════════════════════════════════════════════════════
//  Suite mode
// ═══════════════════════════════════════════════════════════════

pub(super) fn expand_suite(input: &NoiseInput, suite: &Suite) -> TokenStream {
    let rendered_suite = {
        let render = |p: &Path| quote!(#p).to_string().replace(' ', "");
        format!(
            "{} / {} / {}",
            render(&suite.curve),
            render(&suite.cipher),
            render(&suite.hash)
        )
    };
    let ctx = Ctx {
        input,
        name: &input.name,
        curve: &suite.curve,
        cipher: &suite.cipher,
        hash: &suite.hash,
        suite: rendered_suite,
    };
    let flow = Flow::new(input);

    let main = gen_main_struct(&ctx, &flow);
    let pattern_impl = gen_pattern_impl(ctx.input);
    let protocol_impl = gen_protocol_impl(&ctx);
    let sizes = gen_sizes(&ctx);
    let cap = gen_size_cap(&ctx, "PQNoise ");
    let entries = gen_entries(&ctx);
    let initiator = gen_role(&ctx, &flow, Role::Initiator);
    let responder = gen_role(&ctx, &flow, Role::Responder);

    quote! {
        #main
        #pattern_impl
        #protocol_impl
        #sizes
        #cap
        #entries
        #initiator
        #responder
    }
}

/// What the role's last step returns, as (type, doc phrase).
fn completion_doc(ctx: &Ctx<'_>, flow: &Flow, role: Role) -> String {
    let input = ctx.input;
    let other = role.peer().word();
    match flow.completion(input, role) {
        Completion::SendOnly => format!(
            "completes into a send-only `TransportSend`: a one-way pattern never \
             confirms the {other}'s key (its `remote_static()` is the key it was \
             configured with)"
        ),
        Completion::RecvOnly => format!(
            "completes into a receive-only `TransportRecv`: a one-way recipient must \
             never send, and the {other} is anonymous"
        ),
        Completion::Pending => format!(
            "completes into a `PendingTransport`: the {other}'s static key is still a \
             claim, proven only when `PendingTransport::confirm` accepts the {other}'s \
             first transport record"
        ),
        Completion::Transport => {
            if static_source(input, role.peer()).is_some() {
                format!("completes into a `Transport` with the {other}'s static key proven")
            } else {
                format!("completes into a `Transport` (the {other} is anonymous)")
            }
        }
    }
}

fn gen_main_struct(ctx: &Ctx<'_>, flow: &Flow) -> TokenStream {
    let attrs = &ctx.input.attrs;
    let vis = &ctx.input.vis;
    let name = ctx.name;
    let diagram = pattern_diagram(ctx.input);
    let suite = &ctx.suite;
    let wire = ctx.input.wire_name();

    let mut auth = String::new();
    for role in [Role::Initiator, Role::Responder] {
        auth.push_str(&format!(
            "\n* The {} {}.",
            role.word(),
            completion_doc(ctx, flow, role)
        ));
    }
    // One bullet per reading role, since how a claim is released depends
    // on how the role that reads it completes; in the order of each
    // role's first claimed message.
    let mut readers: Vec<(Role, Vec<usize>)> = [Role::Initiator, Role::Responder]
        .into_iter()
        .map(|reader| {
            let claimed = (0..ctx.input.messages.len())
                .filter(|&msg| ctx.input.messages[msg].payload.is_some())
                .filter(|&msg| Role::writer_of(&ctx.input.messages[msg]).peer() == reader)
                .filter(|&msg| Flow::claimed_payload(ctx.input, msg))
                .collect();
            (reader, claimed)
        })
        .filter(|(_, claimed): &(Role, Vec<usize>)| !claimed.is_empty())
        .collect();
    readers.sort_by_key(|(_, claimed)| claimed[0]);
    for (reader, claimed) in readers {
        let list: Vec<String> = claimed.iter().map(|msg| format!("{}", msg + 1)).collect();
        auth.push_str(&format!(
            "\n* The payload of message {list}, read by the {who}, is returned as \
             `Claimed`: it was read while its sender's static key was known but not \
             yet proven. The {who} releases it {release}.",
            list = list.join(", "),
            who = reader.word(),
            release = flow.claim_release(ctx.input, claimed[0]),
        ));
    }

    let generated = format!(
        "\n\n```text\n{diagram}```\n\nA PQNoise (key-encapsulation) handshake, wire \
         name `{wire}`, over the suite {suite}. Generated by `hiss::noise!`. Each \
         handshake message is a fixed-size byte array and no I/O is performed — \
         transporting the messages is the caller's job.\n\n# Authentication\n\nIn a \
         KEM handshake a static key is proven only when its owner sends under a key \
         that depends on a secret encapsulated to it, so authentication is deferred \
         and visible in the types:\n{auth}\n\nThe token rules, the validity rules \
         this pattern satisfies and what each message authenticates are specified \
         in hiss's {PQNOISE_SPEC}.\n\n# Usage\n\n{}",
        usage_note(ctx, flow)
    );
    quote! {
        #(#attrs)*
        #[doc = #generated]
        #[derive(Debug, Clone, Copy, Default)]
        #vis struct #name;
    }
}

/// The `# Usage` section of a KEM pattern: one walkthrough per role, as a
/// doctest that compiles when the suite can be respelled for a doctest
/// crate, or as an uncompiled sketch (opened by [`SKETCH_NOTE`]) when it
/// cannot.
fn usage_note(ctx: &Ctx<'_>, flow: &Flow) -> String {
    // A pattern with a staged first-message read gets a third walkthrough,
    // from the role that reads message 1 (the responder).
    let first = ctx.input.messages.first();
    let staged = first.is_some_and(|line| split_read_on(0, line));
    let staged_heading = if first.is_some_and(|line| staged && psk_at_complete(line)) {
        "As the responder, **staged** — suspend on the claimed identity and choose \
         the PSK across turns:"
    } else {
        "As the responder, **staged** — suspend on the claimed identity and decide \
         across turns:"
    };
    match (
        usage_doctest(ctx, flow, Role::Initiator, false),
        usage_doctest(ctx, flow, Role::Responder, false),
    ) {
        (Some(initiator), Some(responder)) => {
            let mut out = format!(
                "As the initiator:\n\n```\n{initiator}```\n\nAs the responder:\n\n\
                 ```\n{responder}```"
            );
            if staged && let Some(walk) = usage_doctest(ctx, flow, Role::Responder, true) {
                out.push_str(&format!("\n\n{staged_heading}\n\n```\n{walk}```"));
            }
            out
        }
        _ => {
            let mut out = format!(
                "{SKETCH_NOTE}\n\nAs the initiator:\n\n```text\n{}```\n\nAs the \
                 responder:\n\n```text\n{}```",
                usage_snippet(ctx, flow, Role::Initiator, false),
                usage_snippet(ctx, flow, Role::Responder, false),
            );
            if staged {
                out.push_str(&format!(
                    "\n\n{staged_heading}\n\n```text\n{}```",
                    usage_snippet(ctx, flow, Role::Responder, true),
                ));
            }
            out
        }
    }
}

/// A role's KEM walkthrough as a **doctest that compiles**, or `None` when
/// the suite cannot be reached from a doctest crate. The DH generator's
/// `usage_doctest` explains the shape: the visible lines are
/// [`usage_snippet`]'s; the hidden ones re-declare the pattern over the
/// absolutely spelled suite (with its wire name) and bind every placeholder
/// the snippet names, at its real type, as a parameter of a never-called
/// generic function bounded by `KemProvider`.
fn usage_doctest(ctx: &Ctx<'_>, flow: &Flow, role: Role, staged: bool) -> Option<String> {
    let curve = doctest_suite_path(ctx.curve)?;
    let cipher = doctest_suite_path(ctx.cipher)?;
    let hash = doctest_suite_path(ctx.hash)?;
    let name = ctx.name;
    let wire = ctx.input.wire_name();
    let privkey = format!("<__HissCP as ::hiss::provider::CryptoKeyProvider<{curve}>>::PrivateKey");
    let pubkey = format!("<{curve} as ::hiss::curve::Curve>::PublicKey");
    let claimed = format!("::hiss::noise::Claimed<&{pubkey}>");
    // A staged read hands its hook the claim `intro` returned, by reference.
    let staged_claim = format!("&::hiss::noise::Claimed<{pubkey}>");

    // `extern crate hiss;`: see the DH generator (2015-edition consumers).
    let mut out = String::from(
        "# #![allow(unused)]\n# extern crate hiss;\n# fn main() {}\n# ::hiss::noise! {\n",
    );
    out.push_str(&format!(
        "#     pub {name} as {wire:?}<{curve}, {cipher}, {hash}> {{\n"
    ));
    for line in &ctx.input.pre_messages {
        out.push_str(&format!("#         {}\n", line.render()));
    }
    if !ctx.input.pre_messages.is_empty() {
        out.push_str("#         ...\n");
    }
    for line in &ctx.input.messages {
        out.push_str(&format!("#         {}\n", line.render()));
    }
    out.push_str(
        "#     }\n# }\n# fn walkthrough<__HissCP>(\n#     provider: __HissCP,\n#     prologue: &[u8],\n",
    );

    let mut static_key_bound = false;
    for (local, _) in premessage_params(ctx, role) {
        if local {
            out.push_str(&format!("#     static_key: {privkey},\n"));
            static_key_bound = true;
        } else {
            out.push_str(&format!("#     remote_static: {pubkey},\n"));
        }
    }
    for (i, line) in ctx.input.messages.iter().enumerate() {
        if line.dir == role.send_dir() {
            if has_tok(line, Tok::S) && !static_key_bound {
                out.push_str(&format!("#     static_key: {privkey},\n"));
                static_key_bound = true;
            }
            if let Some(payload) = line.payload {
                out.push_str(&format!("#     payload{}: [u8; {}],\n", i + 1, payload.len));
            }
        } else {
            out.push_str(&format!(
                "#     msg{}: [u8; {name}::MSG{}_SIZE],\n",
                i + 1,
                i + 1
            ));
            if has_tok(line, Tok::S) {
                // The rule the DH walkthrough follows: a staged read's
                // decision is `accept_peer`, called on the owned claim
                // `intro` returns, and its PSK goes to `complete()`.
                let staged_here = staged && split_read_on(i, line);
                let (arg, ret) = walkthrough_hook(line, staged_here);
                let claimed = if staged_here {
                    staged_claim.as_str()
                } else {
                    claimed.as_str()
                };
                out.push_str(&format!(
                    "#     {arg}: impl FnOnce(\n#         {claimed},\n\
                     #     ) -> Result<{ret}, ::hiss::noise::HandshakeError>,\n"
                ));
            }
        }
    }
    if ctx.input.has_psk() {
        out.push_str("#     psk: ::hiss::psk::Psk,\n");
    }
    match flow.completion(ctx.input, role) {
        Completion::Pending => {
            out.push_str("#     first_record: &[u8],\n#     buf: &mut [u8],\n");
        }
        // A one-way half's first record: what the sender seals, or the
        // record the recipient opens, and the buffer it writes into.
        Completion::SendOnly => out.push_str("#     plaintext: &[u8],\n#     buf: &mut [u8],\n"),
        Completion::RecvOnly => out.push_str("#     record: &[u8],\n#     buf: &mut [u8],\n"),
        Completion::Transport => {}
    }
    out.push_str("# ) -> Result<(), ::hiss::noise::HandshakeError>\n");
    out.push_str(&format!(
        "# where\n#     __HissCP: ::hiss::provider::KemProvider<{curve}>,\n# {{\n"
    ));
    out.push_str(&usage_snippet(ctx, flow, role, staged));
    out.push_str("# Ok(())\n# }\n");
    Some(out)
}

/// The visible walkthrough of a KEM role (design §6.7): the deferred
/// authentication is spelled out — a peer static known but unproven is
/// shown as `claimed_static()`, right after construction when it is
/// pre-known; hooks receive `Claimed` keys; a pending completion is
/// confirmed by the peer's first transport record; `Claimed` payloads are
/// released by the confirmed transport's `vouch`; one-way roles bind
/// `TransportSend` / `TransportRecv`.
fn usage_snippet(ctx: &Ctx<'_>, flow: &Flow, role: Role, staged: bool) -> String {
    let name = ctx.name;
    let params = premessage_params(ctx, role);
    let fallible = params.iter().any(|(local, _)| *local);
    let completion = flow.completion(ctx.input, role);
    let last = ctx.input.messages.len() - 1;
    let final_state = match completion {
        Completion::Pending => "pending",
        _ => "transport",
    };

    let mut out = String::new();
    let mut pre_args = String::new();
    for (local, _) in &params {
        pre_args.push_str(if *local {
            ", static_key"
        } else {
            ", remote_static"
        });
    }
    out.push_str(&format!(
        "let hs = {name}::{}(provider, prologue{pre_args}){};\n",
        role.name().to_lowercase(),
        if fallible { "?" } else { "" },
    ));
    // (g) A pre-known peer static is a claim from the start.
    if Flow::peer_static(ctx.input, role, 0) == PeerStatic::Claimed {
        out.push_str(if completion == Completion::SendOnly {
            "// Pre-known and configured: a one-way pattern never proves the recipient\n\
             // holds the private key, so this stays a claim.\n\
             let claimed_peer = hs.claimed_static();\n"
        } else {
            "// Pre-known, but a claim until the peer proves it holds the private key:\n\
             // filter on it (an allow-list), never treat it as authenticated.\n\
             let claimed_peer = hs.claimed_static();\n"
        });
    }

    let mut claimed_payloads = Vec::new();
    for (i, line) in ctx.input.messages.iter().enumerate() {
        let state = if i == last { final_state } else { "hs" };
        if line.dir == role.send_dir() {
            let mut args = String::new();
            for (tok, _) in &line.tokens {
                match tok {
                    Tok::S => args.push_str(", static_key"),
                    Tok::Psk => args.push_str(", &psk"),
                    _ => {}
                }
            }
            if line.payload.is_some() {
                args.push_str(&format!(", &payload{}", i + 1));
            }
            let args = args.trim_start_matches(", ");
            out.push_str(&format!(
                "let (msg{}, {state}) = hs.write_message_{}({args})?; // {}\n",
                i + 1,
                i + 1,
                line.render(),
            ));
            continue;
        }
        if staged && split_read_on(i, line) {
            let split = intro_split(line);
            let late_psk = psk_at_complete(line);
            // Arguments in token order, as `gen_split_read` takes them.
            let mut intro_args = format!("&msg{}", i + 1);
            for (tok, _) in &line.tokens[..split] {
                if *tok == Tok::Psk {
                    intro_args.push_str(", &psk");
                }
            }
            let complete_args = if late_psk { "&psk" } else { "" };
            let claimed = line.payload.is_some() && Flow::claimed_payload(ctx.input, i);
            let binding = if line.payload.is_some() {
                format!("(payload{}, {state})", i + 1)
            } else {
                state.to_string()
            };
            if claimed {
                claimed_payloads.push(i + 1);
            }
            out.push_str(&format!(
                "// Stage 1 pays the `skem` decapsulation with our static key and stops at\n\
                 // the static the peer *claims*. Park `mid` across turns; drop it to reject.\n\
                 let (claimed_peer, mid) = hs.read_message_{}_intro({intro_args})?; // {}\n",
                i + 1,
                line.render(),
            ));
            // The decision the one-shot read takes in its `_with` closure,
            // in the open, as the DH staged walkthrough shows it.
            out.push_str(
                "// `accept_peer` may reject the claim (`Err` aborts here), never trust it.\n\
                 accept_peer(&claimed_peer)?;\n",
            );
            if late_psk {
                out.push_str(
                    "// Choose the PSK by the claimed identity; a wrong one fails `complete`.\n",
                );
            }
            let until = match Flow::proof_message(ctx.input, role) {
                Some(msg) => format!("its message {}", msg + 1),
                None => "its first transport record".to_string(),
            };
            // A `psk` anywhere in the message keys its tail, so completing
            // does show the writer held the PSK — and nothing more.
            if has_tok(line, Tok::Psk) {
                out.push_str(&format!(
                    "// Completing shows only that message {} was written with this PSK;\n\
                     // the peer's static key stays a claim until {until}.\n",
                    i + 1
                ));
            } else {
                out.push_str(&format!(
                    "// Completing proves nothing about the peer: its key stays a claim\n\
                     // until {until}.\n"
                ));
            }
            if claimed {
                out.push_str(&format!(
                    "// `payload{}` is `Claimed`: its sender's static is not proven yet.\n",
                    i + 1
                ));
            }
            out.push_str(&format!(
                "let {binding} = mid.complete({complete_args})?;\n"
            ));
            continue;
        }
        let hook = has_tok(line, Tok::S);
        let lookup = hook && psk_after_s(line);
        // Arguments in token order, as `gen_read_method` takes them.
        let mut args = format!("&msg{}", i + 1);
        for (tok, _) in &line.tokens {
            match tok {
                Tok::S if hook && !lookup => args.push_str(", accept_peer"),
                Tok::Psk if lookup => args.push_str(", psk_for_peer"),
                Tok::Psk => args.push_str(", &psk"),
                _ => {}
            }
        }
        let claimed = line.payload.is_some() && Flow::claimed_payload(ctx.input, i);
        let binding = if line.payload.is_some() {
            format!("(payload{}, {state})", i + 1)
        } else {
            state.to_string()
        };
        if claimed {
            claimed_payloads.push(i + 1);
        }
        if lookup {
            out.push_str(
                "// `s` names the peer before `psk` needs a key, so the lookup picks the\n\
                 // PSK by the identity the peer *claims* (`Err` rejects one you hold no\n\
                 // PSK for). It is not proven yet: side effects must not trust it.\n",
            );
        } else if hook {
            out.push_str(
                "// The identity this message reveals is a claim, proven only later:\n\
                 // `accept_peer` may reject it (`Err` aborts here), never trust it.\n",
            );
        }
        if claimed {
            out.push_str(&format!(
                "// `payload{}` is `Claimed`: its sender's static is not proven yet.\n",
                i + 1
            ));
        }
        out.push_str(&format!(
            "let {binding} = hs.read_message_{}{}({args})?; // {}\n",
            i + 1,
            if hook { "_with" } else { "" },
            line.render(),
        ));
        if hook && i < last {
            match Flow::peer_static(ctx.input, role, i + 1) {
                PeerStatic::Claimed => {
                    out.push_str("let claimed_peer = hs.claimed_static(); // still a claim\n")
                }
                // `Confirmed` is unreachable here: confirming a static takes
                // an earlier `skem` to it, and the KEM rules let no static
                // be known before the `s` that reveals it is read.
                PeerStatic::Confirmed | PeerStatic::Unknown => {}
            }
        }
    }

    let peer_known = static_source(ctx.input, role.peer()).is_some();
    match completion {
        Completion::Pending => out.push_str(
            "// The peer's static is still a claim: `pending` can `send` (readable only\n\
             // by the claimed key's holder, weak forward secrecy until confirmed) but\n\
             // not receive. The peer's first transport record proves the key — an\n\
             // empty one is enough. `Err` here is terminal: tear the session down.\n\
             let (n, transport) = pending.confirm(first_record, buf)?;\n\
             let peer_identity = transport.remote_static(); // proven\n",
        ),
        Completion::Transport if peer_known => {
            out.push_str("let peer_identity = transport.remote_static(); // proven\n")
        }
        Completion::Transport => {}
        Completion::SendOnly => out.push_str(&format!(
            "// One-way: a send-only transport. Its `remote_static()` is the key it\n\
             // encrypted to — configured, never confirmed.\n\
             let mut transport: hiss::noise::TransportSend<{name}> = transport;\n\
             // `buf` holds at least `plaintext.len() + TransportSend::<{name}>::OVERHEAD` bytes.\n\
             let n = transport.encrypt(plaintext, buf)?; // the record is `&buf[..n]`\n"
        )),
        Completion::RecvOnly => out.push_str(&format!(
            "// One-way: a receive-only transport — the recipient must never send.\n\
             let mut transport: hiss::noise::TransportRecv<{name}> = transport;\n\
             let n = transport.decrypt(record, buf)?; // the plaintext is `&buf[..n]`\n"
        )),
    }
    if matches!(completion, Completion::Pending | Completion::Transport) {
        for msg in claimed_payloads {
            out.push_str(&format!(
                "let payload{msg} = transport.vouch(payload{msg})?; // now a fact\n"
            ));
        }
    }
    out
}

// ── Constructors ─────────────────────────────────────────────────

fn gen_entries(ctx: &Ctx<'_>) -> TokenStream {
    let name = ctx.name;
    let curve = ctx.curve;
    let mut fns = TokenStream::new();
    for role in [Role::Initiator, Role::Responder] {
        let fn_name = format_ident!("{}", role.name().to_lowercase());
        let first = ctx.state_ident(role, 0);
        let params = premessage_params(ctx, role);
        let fallible = params.iter().any(|(local, _)| *local);

        let mut args = TokenStream::new();
        let mut setup = TokenStream::new();
        for (local, arg) in &params {
            if *local {
                let privkey = ctx.privkey_ty();
                args.extend(quote!(, #arg: #privkey));
                setup.extend(quote! {
                    ::hiss::noise::support::set_s(&mut __hiss_inner, #arg)?;
                });
            } else {
                let pubkey = ctx.pubkey_ty();
                args.extend(quote!(, #arg: #pubkey));
                setup.extend(quote! {
                    ::hiss::noise::support::set_rs(&mut __hiss_inner, #arg);
                });
            }
        }

        let mut doc = format!(
            "Begin the `{name}` PQNoise handshake as the **{}**.\n\n\
             `prologue` is arbitrary context both parties must agree on — it is \
             mixed into the transcript before anything else, and a mismatch fails \
             the first authenticated token. Use `&[]` for none.",
            role.word(),
        );
        for ((local, _), line) in params.iter().zip(&ctx.input.pre_messages) {
            let what = if *local {
                "`static_key` — our static KEM key pair is known to the peer in \
                 advance; provide its private half"
            } else {
                "`remote_static` — the peer's static public (encapsulation) key, \
                 known in advance (pinned, configured, or exchanged out of band). A \
                 typed key has already passed the curve's validation (for ML-KEM, \
                 the FIPS 203 §7.2 checks when it was parsed). It remains a claim, \
                 observable as `claimed_static()`, until the peer proves it holds \
                 the private key"
            };
            doc.push_str(&format!("\n\nPre-message `{}`: {what}.", line.render()));
        }

        let body = quote! {
            #[allow(unused_mut)]
            let mut __hiss_inner =
                ::hiss::noise::support::new_handshake_kem::<#name, __HissCP>(provider, prologue);
            #setup
        };
        let f = if fallible {
            quote! {
                #[doc = #doc]
                pub fn #fn_name<__HissCP>(
                    provider: __HissCP,
                    prologue: &[u8]
                    #args
                ) -> ::core::result::Result<#first<__HissCP>, ::hiss::noise::HandshakeError>
                where
                    __HissCP: ::hiss::provider::KemProvider<#curve>,
                {
                    #body
                    ::core::result::Result::Ok(#first { inner: __hiss_inner })
                }
            }
        } else {
            quote! {
                #[doc = #doc]
                pub fn #fn_name<__HissCP>(
                    provider: __HissCP,
                    prologue: &[u8]
                    #args
                ) -> #first<__HissCP>
                where
                    __HissCP: ::hiss::provider::KemProvider<#curve>,
                {
                    #body
                    #first { inner: __hiss_inner }
                }
            }
        };
        fns.extend(f);
    }
    quote! {
        impl #name {
            #fns
        }
    }
}

// ── Role state machines ──────────────────────────────────────────

fn gen_role(ctx: &Ctx<'_>, flow: &Flow, role: Role) -> TokenStream {
    let mut out = TokenStream::new();
    let mut local_e: Option<usize> = None;
    let mut remote_e: Option<usize> = None;
    for (msg, line) in ctx.input.messages.iter().enumerate() {
        out.extend(gen_state_struct(ctx, role, msg));
        out.extend(gen_key_accessors(ctx, role, msg, local_e, remote_e));
        let ours = line.dir == role.send_dir();
        if ours {
            out.extend(gen_write_message(ctx, flow, role, msg));
        } else {
            out.extend(gen_read_message(ctx, flow, role, msg));
            if split_read_on(msg, line) {
                out.extend(gen_split_read(ctx, flow, role, msg));
            }
        }
        if has_tok(line, Tok::E) {
            if ours {
                local_e = Some(msg);
            } else {
                remote_e = Some(msg);
            }
        }
    }
    out
}

/// Accessors on the state awaiting message `msg`, generated only where the
/// key is guaranteed present. The peer's static key is `remote_static()`
/// once proven and `claimed_static()` while it is a claim.
fn gen_key_accessors(
    ctx: &Ctx<'_>,
    role: Role,
    msg: usize,
    local_e: Option<usize>,
    remote_e: Option<usize>,
) -> TokenStream {
    let peer_static = Flow::peer_static(ctx.input, role, msg);
    if local_e.is_none() && remote_e.is_none() && peer_static == PeerStatic::Unknown {
        return quote!();
    }
    let id = ctx.state_ident(role, msg);
    let curve = ctx.curve;
    let pubkey = ctx.pubkey_ty();
    let mut fns = TokenStream::new();
    if let Some(set_by) = local_e {
        let doc = format!(
            "Our ephemeral public (encapsulation) key, generated by message {}'s \
             `e` token.",
            set_by + 1,
        );
        fns.extend(quote! {
            #[doc = #doc]
            pub fn local_ephemeral(&self) -> &#pubkey {
                ::hiss::noise::support::local_ephemeral(&self.inner)
                    .expect("set by an earlier message; guaranteed by the state machine")
            }
        });
    }
    if let Some(set_by) = remote_e {
        let doc = format!(
            "The peer's ephemeral public (encapsulation) key, read from message \
             {}'s `e` token.",
            set_by + 1,
        );
        fns.extend(quote! {
            #[doc = #doc]
            pub fn remote_ephemeral(&self) -> &#pubkey {
                ::hiss::noise::support::remote_ephemeral(&self.inner)
                    .expect("set by an earlier message; guaranteed by the state machine")
            }
        });
    }
    let source = match static_source(ctx.input, role.peer()) {
        Some((None, _)) => "supplied up front via the pre-message argument of the \
                            constructor"
            .to_string(),
        Some((Some(at), _)) => format!("revealed by message {}'s `s` token", at + 1),
        None => String::new(),
    };
    match peer_static {
        PeerStatic::Unknown => {}
        PeerStatic::Claimed => {
            let doc = format!(
                "The peer's static public key, {source} — a **claim**: the peer has \
                 not yet proven it holds the private key. Use it to filter (reject \
                 a peer that is not on an allow-list), never as an authenticated \
                 identity."
            );
            fns.extend(quote! {
                #[doc = #doc]
                pub fn claimed_static(&self) -> ::hiss::noise::Claimed<&#pubkey> {
                    ::hiss::noise::support::claimed_remote_static(&self.inner)
                        .expect("set by an earlier step; guaranteed by the state machine")
                }
            });
        }
        PeerStatic::Confirmed => {
            let doc = format!(
                "The peer's static public key, {source} — **proven**: the peer has \
                 sent under a key that depends on a secret encapsulated to it."
            );
            fns.extend(quote! {
                #[doc = #doc]
                pub fn remote_static(&self) -> &#pubkey {
                    ::hiss::noise::support::remote_static(&self.inner)
                        .expect("set by an earlier step; guaranteed by the state machine")
                }
            });
        }
    }
    quote! {
        impl<__HissCP> #id<__HissCP>
        where
            __HissCP: ::hiss::provider::CryptoKeyProvider<#curve>,
        {
            #fns
        }
    }
}

/// The type and expression after message `msg`: the next state, or the
/// role's completion.
fn next_state(ctx: &Ctx<'_>, flow: &Flow, role: Role, msg: usize) -> (TokenStream, TokenStream) {
    let name = ctx.name;
    if msg + 1 < ctx.input.messages.len() {
        let id = ctx.state_ident(role, msg + 1);
        return (quote!(#id<__HissCP>), quote!(#id { inner: self.inner }));
    }
    let role_ty = role.hiss_ty();
    let support = quote!(::hiss::noise::support);
    match flow.completion(ctx.input, role) {
        Completion::Transport => (
            quote!(::hiss::noise::Transport<#name>),
            quote!(#support::into_transport_kem::<#name, #role_ty, __HissCP>(self.inner)?),
        ),
        Completion::Pending => (
            quote!(::hiss::noise::PendingTransport<#name>),
            quote!(#support::into_pending_kem::<#name, #role_ty, __HissCP>(self.inner)?),
        ),
        Completion::SendOnly => (
            quote!(::hiss::noise::TransportSend<#name>),
            quote!(#support::into_send_only_kem::<#name, #role_ty, __HissCP>(self.inner)?),
        ),
        Completion::RecvOnly => (
            quote!(::hiss::noise::TransportRecv<#name>),
            quote!(#support::into_recv_only_kem::<#name, #role_ty, __HissCP>(self.inner)),
        ),
    }
}

/// One token's bullet in a message method's doc. `one_way` is whether the
/// pattern is one-way (Noise §7.4): its recipient never sends, so nothing it
/// does proves its static key, and the received-`skem` bullet must not say
/// that its next message will.
fn token_bullet(tok: Tok, sending: bool, one_way: bool) -> &'static str {
    match (tok, sending) {
        (Tok::E, true) => {
            "`e` — generates a fresh ephemeral KEM key pair and writes its public \
             (encapsulation) key in the clear"
        }
        (Tok::E, false) => {
            "`e` — reads the peer's ephemeral public (encapsulation) key and \
             validates it (for ML-KEM, FIPS 203 §7.2)"
        }
        (Tok::S, true) => {
            "`s` — writes our static public key, encrypted once the cipher is \
             keyed (consumes `static_key`)"
        }
        (Tok::S, false) => {
            "`s` — reads (and decrypts) the peer's static public key and validates \
             it; it is a **claim** until the peer proves it holds the private key"
        }
        (Tok::Ekem, true) => {
            "`ekem` — encapsulates a fresh secret to the peer's ephemeral key, \
             writes the ciphertext in the clear and mixes the secret into the key \
             schedule"
        }
        (Tok::Ekem, false) => {
            "`ekem` — reads the ciphertext and decapsulates it with our ephemeral \
             key, which is then destroyed, mixing the secret into the key schedule. \
             A ciphertext that does not decapsulate correctly is not detected \
             here: the message's authentication tag fails (`DecryptionFailed`); \
             an error from the provider itself is `HandshakeError::Crypto`"
        }
        (Tok::Skem, true) => {
            "`skem` — encapsulates a fresh secret to the peer's static key, writes \
             the ciphertext (encrypted once the cipher is keyed) and mixes the \
             secret into the key schedule: from here on only the holder of that \
             static key can follow the handshake"
        }
        (Tok::Skem, false) if one_way => {
            "`skem` — reads (and decrypts) the ciphertext and decapsulates it with \
             our static key, mixing the secret into the key schedule. A ciphertext \
             the key rejects is not detected here (a later tag in this message \
             fails, `DecryptionFailed`); an error from the provider itself is \
             `HandshakeError::Crypto`"
        }
        (Tok::Skem, false) => {
            "`skem` — reads (and decrypts) the ciphertext and decapsulates it with \
             our static key, mixing the secret into the key schedule; the next \
             thing we send proves our static key to the peer. A ciphertext the key \
             rejects is not detected here (a later tag in this message fails, \
             `DecryptionFailed`); an error from the provider itself is \
             `HandshakeError::Crypto`"
        }
        (Tok::Psk, _) => "`psk` — mixes the pre-shared key into the key schedule",
        (Tok::Ee | Tok::Es | Tok::Se | Tok::Ss, _) => {
            unreachable!("the parser rejects DH tokens in a KEM pattern")
        }
    }
}

fn payload_doc(ctx: &Ctx<'_>, msg: usize, n: usize, sending: bool) -> String {
    let keying = tail_keying(ctx, msg);
    let claimed = Flow::claimed_payload(ctx.input, msg);
    match (sending, keying) {
        (true, TailKey::Secret) => format!(
            "\n\nThe message also carries a {n}-byte application payload, supplied \
             as `payload` and sealed into the message's tail: encrypted and \
             authenticated under a key derived from a secret (a KEM shared secret \
             or the PSK), readable only by a peer that can follow this handshake's \
             key schedule. Its exact security is that of this message's position \
             in the handshake — see the pattern tables in hiss's {PQNOISE_SPEC} \
             (authentication, and forward secrecy against a later key compromise) \
             before trusting it with secrets."
        ),
        (true, TailKey::Public) => format!(
            "\n\nThe message also carries a {n}-byte application payload, supplied \
             as `payload` and sealed into the message's tail. {PUBLIC_KEY_SENDING}"
        ),
        (true, TailKey::Clear) => format!(
            "\n\nThe message also carries a {n}-byte application payload, supplied \
             as `payload` and appended as the message's tail. The cipher is **not \
             yet keyed** at this point, so the payload travels **in the clear** — \
             readable, and undetectably alterable at this message, by anyone on the \
             wire. It is still mixed into the transcript, so a tampered payload \
             fails the next authenticated token later in the handshake."
        ),
        (false, _) => {
            let integrity = match keying {
                TailKey::Secret => {
                    "The cipher **is keyed** by a secret at this point, so the tail was \
                     decrypted and its authentication tag verified — a tampered tail \
                     fails with `DecryptionFailed`."
                }
                TailKey::Public => PUBLIC_KEY_RECEIVING,
                TailKey::Clear => {
                    "The cipher is **not yet keyed** at this point, so the payload \
                     travelled **in the clear** and nothing verifies it at this read — a \
                     wire tamper is only caught by the next authenticated token later in \
                     the handshake."
                }
            };
            if claimed {
                let psk_mixed = ctx.input.messages[..=msg]
                    .iter()
                    .any(|line| has_tok(line, Tok::Psk));
                let who = if psk_mixed {
                    "anyone holding the PSK (the reader included) could have sent it \
                     under that identity"
                } else {
                    "anyone could have sent it under that identity"
                };
                format!(
                    "\n\nThe message also carries a {n}-byte application payload, \
                     returned on success as a `Claimed<[u8; {n}]>`. {integrity} Its \
                     sender's static key is known but **not yet proven**, so {who}: \
                     release it {release} (or read it, unchecked, with \
                     `Claimed::unverified`).",
                    release = Flow::new(ctx.input).claim_release(ctx.input, msg)
                )
            } else {
                format!(
                    "\n\nThe message also carries a {n}-byte application payload, \
                     returned by value on success. {integrity} Its properties are \
                     those of this message's position in the handshake (see hiss's \
                     {PQNOISE_SPEC})."
                )
            }
        }
    }
}

fn message_doc(ctx: &Ctx<'_>, flow: &Flow, role: Role, msg: usize, sending: bool) -> String {
    let name = ctx.name;
    let line = &ctx.input.messages[msg];
    let mut doc = if sending {
        format!(
            "Build handshake message {} (`{}`) and return it as a \
             [`{name}::MSG{}_SIZE`]-byte array — transport it to the peer however \
             you like. Token by token:\n",
            msg + 1,
            line.render(),
            msg + 1,
        )
    } else {
        format!(
            "Process the peer's handshake message {} (`{}`), exactly \
             [`{name}::MSG{}_SIZE`] bytes. Token by token:\n",
            msg + 1,
            line.render(),
            msg + 1,
        )
    };
    for (k, (tok, _)) in line.tokens.iter().enumerate() {
        doc.push_str(&format!(
            "\n* {}",
            token_bullet(*tok, sending, flow.one_way)
        ));
        if *tok == Tok::S {
            doc.push_str(static_keying_note(ctx.input, msg, k));
        }
    }
    if let Some(payload) = line.payload {
        doc.push_str(&payload_doc(ctx, msg, payload.len, sending));
    }
    if sending {
        doc.push_str(
            "\n\nRefuses with `HandshakeError::FreshnessViolation` to encrypt \
             anything under keys carrying none of our own fresh material — which \
             `noise!` has already ruled out for this pattern.",
        );
    }
    if msg + 1 == ctx.input.messages.len() {
        doc.push_str(&format!(
            "\n\nThis is the final handshake message: the {} {}.",
            role.word(),
            completion_doc(ctx, flow, role)
        ));
    }
    doc
}

fn gen_write_message(ctx: &Ctx<'_>, flow: &Flow, role: Role, msg: usize) -> TokenStream {
    let line = &ctx.input.messages[msg];
    let id = ctx.state_ident(role, msg);
    let curve = ctx.curve;
    let size = ctx.size_path(msg);
    let support = quote!(::hiss::noise::support);
    let method = method_ident(true, msg);
    let (next_ty, next_expr) = next_state(ctx, flow, role, msg);
    let doc = message_doc(ctx, flow, role, msg, true);

    let mut args = TokenStream::new();
    let mut stmts = TokenStream::new();
    for (tok, _) in &line.tokens {
        match tok {
            Tok::E => stmts.extend(quote! {
                let __hiss_n = #support::send_e_kem(&mut self.inner, &mut __hiss_buf[__hiss_cursor..])?;
                let __hiss_cursor = __hiss_cursor + __hiss_n;
            }),
            Tok::S => {
                let privkey = ctx.privkey_ty();
                args.extend(quote!(, static_key: #privkey));
                stmts.extend(quote! {
                    let __hiss_n = #support::send_s_kem(&mut self.inner, &mut __hiss_buf[__hiss_cursor..], static_key)?;
                    let __hiss_cursor = __hiss_cursor + __hiss_n;
                });
            }
            Tok::Ekem => stmts.extend(quote! {
                let __hiss_n = #support::send_ekem(&mut self.inner, &mut __hiss_buf[__hiss_cursor..])?;
                let __hiss_cursor = __hiss_cursor + __hiss_n;
            }),
            Tok::Skem => stmts.extend(quote! {
                let __hiss_n = #support::send_skem(&mut self.inner, &mut __hiss_buf[__hiss_cursor..])?;
                let __hiss_cursor = __hiss_cursor + __hiss_n;
            }),
            Tok::Psk => {
                args.extend(quote!(, psk: &::hiss::psk::Psk));
                stmts.extend(quote! {
                    #support::psk(&mut self.inner, psk)?;
                });
            }
            Tok::Ee | Tok::Es | Tok::Se | Tok::Ss => {
                unreachable!("the parser rejects DH tokens in a KEM pattern")
            }
        }
    }
    let tail_arg = match line.payload {
        Some(payload) => {
            let n = payload.len;
            args.extend(quote!(, payload: &[u8; #n]));
            quote!(payload)
        }
        None => quote!(&[]),
    };

    quote! {
        impl<__HissCP> #id<__HissCP>
        where
            __HissCP: ::hiss::provider::KemProvider<#curve>,
        {
            #[doc = #doc]
            pub fn #method(
                mut self
                #args
            ) -> ::core::result::Result<([u8; #size], #next_ty), ::hiss::noise::HandshakeError>
            {
                let mut __hiss_buf = [0u8; #size];
                let __hiss_cursor = 0usize;
                #stmts
                let __hiss_tail = #support::send_tail_kem(&mut self.inner, &mut __hiss_buf[__hiss_cursor..], #tail_arg)?;
                ::core::debug_assert_eq!(__hiss_cursor + __hiss_tail, #size, "message size bookkeeping");
                ::core::result::Result::Ok((__hiss_buf, #next_expr))
            }
        }
    }
}

/// How a read exposes the identity its `s` reveals (as in the DH
/// generator, but the identity is always a `Claimed` value).
#[derive(Clone, Copy, PartialEq, Eq)]
enum ReadStyle {
    Plain,
    /// A PSK lookup closure over the claimed identity (`s` before `psk`).
    Lookup,
    /// A verification closure over the claimed identity.
    Verify,
}

fn gen_read_message(ctx: &Ctx<'_>, flow: &Flow, role: Role, msg: usize) -> TokenStream {
    let line = &ctx.input.messages[msg];
    let id = ctx.state_ident(role, msg);
    let curve = ctx.curve;
    let mut methods = gen_read_method(ctx, flow, role, msg, ReadStyle::Plain);
    if psk_after_s(line) {
        methods.extend(gen_read_method(ctx, flow, role, msg, ReadStyle::Lookup));
    } else if verify_on_read(line) {
        methods.extend(gen_read_method(ctx, flow, role, msg, ReadStyle::Verify));
    }
    quote! {
        impl<__HissCP> #id<__HissCP>
        where
            __HissCP: ::hiss::provider::KemProvider<#curve>,
        {
            #methods
        }
    }
}

fn gen_read_method(
    ctx: &Ctx<'_>,
    flow: &Flow,
    role: Role,
    msg: usize,
    style: ReadStyle,
) -> TokenStream {
    let line = &ctx.input.messages[msg];
    let size = ctx.size_path(msg);
    let method = match style {
        ReadStyle::Plain => method_ident(false, msg),
        ReadStyle::Lookup | ReadStyle::Verify => with_ident(msg),
    };
    let (next_ty, next_expr) = next_state(ctx, flow, role, msg);

    let mut doc = message_doc(ctx, flow, role, msg, false);
    let with = with_ident(msg);
    match style {
        ReadStyle::Plain if psk_after_s(line) => doc.push_str(&format!(
            "\n\nThe PSK is supplied up front. When it must instead be selected by \
             the identity this message claims (per-peer PSKs), use \
             [`{with}`](Self::{with}).",
        )),
        ReadStyle::Plain if verify_on_read(line) => doc.push_str(&format!(
            "\n\nThis message reveals the peer's claimed static identity. To reject \
             an unknown peer as soon as it is read — before the message's remaining \
             tokens are processed — use [`{with}`](Self::{with}).",
        )),
        ReadStyle::Lookup => doc.push_str(
            "\n\nVariant taking the PSK as a **lookup**: the closure receives the \
             identity this message claims, as a `Claimed` key, and returns the PSK \
             enrolled for it — or an error (e.g. `HandshakeError::PeerRejected`) to \
             reject the peer and abort the handshake. The identity is a claim: \
             selecting a PSK by it is sound (a mismatch fails the handshake), but \
             side effects in the closure must not treat the key as authenticated — \
             in a KEM handshake it is proven only later, when the peer sends under \
             a key that depends on an `skem` to it.",
        ),
        ReadStyle::Verify => doc.push_str(
            "\n\nVariant taking a **verification** closure: it receives the identity \
             this message claims, as a `Claimed` key, as soon as it is read — before \
             the message's remaining tokens are processed. Return `Ok(())` to \
             accept, or an error (e.g. `HandshakeError::PeerRejected`) to reject: \
             the handshake aborts and no next state is produced. The identity is a \
             claim: rejecting is always safe, but side effects in the closure must \
             not treat the key as authenticated — in a KEM handshake it is proven \
             only later, when the peer sends under a key that depends on an `skem` \
             to it.",
        ),
        ReadStyle::Plain => {}
    }

    if split_read_on(msg, line) {
        let intro = intro_ident(msg);
        let and_psk = if psk_at_complete(line) {
            ", and supply the PSK only on acceptance"
        } else {
            ""
        };
        doc.push_str(&format!(
            "\n\nTo hold the decision on the claimed identity **across event-loop \
             turns** instead of inside this call{and_psk}, use \
             [`{intro}`](Self::{intro})."
        ));
    }

    let (args, stmts) = read_token_stmts(ctx, style, &line.tokens, false);
    let (ret_ty, tail, ok_expr) = recv_tail_arm(
        ctx,
        msg,
        &(next_ty, next_expr),
        quote!(&message[__hiss_cursor..]),
    );

    quote! {
        #[doc = #doc]
        pub fn #method(
            mut self,
            message: &[u8; #size]
            #args
        ) -> ::core::result::Result<#ret_ty, ::hiss::noise::HandshakeError> {
            let __hiss_cursor = 0usize;
            #stmts
            #tail
            ::core::result::Result::Ok(#ok_expr)
        }
    }
}

/// Per-token parameters and statements for a received KEM message's token
/// slice: the one engine-call sequence behind every KEM read surface (the
/// one-shot read, its `_with` variant, and the staged pair, which splits it
/// in two). With `expose_s`, a `Plain`-style `s` binds the revealed static
/// as `__hiss_remote_static`, for the staged `intro`, which returns it.
fn read_token_stmts(
    ctx: &Ctx<'_>,
    style: ReadStyle,
    tokens: &[(Tok, Span)],
    expose_s: bool,
) -> (TokenStream, TokenStream) {
    let support = quote!(::hiss::noise::support);
    let pubkey = ctx.pubkey_ty();
    let claimed_key = quote!(::hiss::noise::Claimed<&#pubkey>);
    let mut args = TokenStream::new();
    let mut stmts = TokenStream::new();
    for (tok, _) in tokens {
        match tok {
            Tok::E => stmts.extend(quote! {
                let (_, __hiss_n) =
                    #support::recv_e_kem(&mut self.inner, &message[__hiss_cursor..])?;
                let __hiss_cursor = __hiss_cursor + __hiss_n;
            }),
            Tok::S => match style {
                ReadStyle::Verify => {
                    args.extend(quote! {
                        , verify: impl ::core::ops::FnOnce(
                            #claimed_key,
                        ) -> ::core::result::Result<(), ::hiss::noise::HandshakeError>
                    });
                    stmts.extend(quote! {
                        let (__hiss_remote_static, __hiss_n) =
                            #support::recv_s_kem(&mut self.inner, &message[__hiss_cursor..])?;
                        let __hiss_cursor = __hiss_cursor + __hiss_n;
                        verify(#support::claim(&self.inner, &__hiss_remote_static))?;
                    });
                }
                ReadStyle::Lookup => stmts.extend(quote! {
                    let (__hiss_remote_static, __hiss_n) =
                        #support::recv_s_kem(&mut self.inner, &message[__hiss_cursor..])?;
                    let __hiss_cursor = __hiss_cursor + __hiss_n;
                }),
                ReadStyle::Plain if expose_s => stmts.extend(quote! {
                    let (__hiss_remote_static, __hiss_n) =
                        #support::recv_s_kem(&mut self.inner, &message[__hiss_cursor..])?;
                    let __hiss_cursor = __hiss_cursor + __hiss_n;
                }),
                ReadStyle::Plain => stmts.extend(quote! {
                    let (_, __hiss_n) =
                        #support::recv_s_kem(&mut self.inner, &message[__hiss_cursor..])?;
                    let __hiss_cursor = __hiss_cursor + __hiss_n;
                }),
            },
            Tok::Ekem => stmts.extend(quote! {
                let __hiss_n = #support::recv_ekem(&mut self.inner, &message[__hiss_cursor..])?;
                let __hiss_cursor = __hiss_cursor + __hiss_n;
            }),
            Tok::Skem => stmts.extend(quote! {
                let __hiss_n = #support::recv_skem(&mut self.inner, &message[__hiss_cursor..])?;
                let __hiss_cursor = __hiss_cursor + __hiss_n;
            }),
            Tok::Psk => match style {
                ReadStyle::Lookup => {
                    args.extend(quote! {
                        , psk: impl ::core::ops::FnOnce(
                            #claimed_key,
                        ) -> ::core::result::Result<::hiss::psk::Psk, ::hiss::noise::HandshakeError>
                    });
                    stmts.extend(quote! {
                        let __hiss_psk = psk(#support::claim(&self.inner, &__hiss_remote_static))?;
                        #support::psk(&mut self.inner, &__hiss_psk)?;
                    });
                }
                ReadStyle::Plain | ReadStyle::Verify => {
                    args.extend(quote!(, psk: &::hiss::psk::Psk));
                    stmts.extend(quote! {
                        #support::psk(&mut self.inner, psk)?;
                    });
                }
            },
            Tok::Ee | Tok::Es | Tok::Se | Tok::Ss => {
                unreachable!("the parser rejects DH tokens in a KEM pattern")
            }
        }
    }
    (args, stmts)
}

/// The tail of a received KEM message: the return type, the statements that
/// decrypt and verify it from `input` (the message's un-read bytes) and the
/// success value — the payload `Claimed` where [`Flow::claimed_payload`]
/// says so.
fn recv_tail_arm(
    ctx: &Ctx<'_>,
    msg: usize,
    next: &(TokenStream, TokenStream),
    input: TokenStream,
) -> (TokenStream, TokenStream, TokenStream) {
    let support = quote!(::hiss::noise::support);
    let line = &ctx.input.messages[msg];
    let (next_ty, next_expr) = next;
    let claimed = Flow::claimed_payload(ctx.input, msg);
    let (ret_ty, tail, ok_expr) = match line.payload {
        Some(payload) => {
            let n = payload.len;
            if claimed {
                (
                    quote!((::hiss::noise::Claimed<[u8; #n]>, #next_ty)),
                    quote! {
                        let mut __hiss_payload = [0u8; #n];
                        #support::recv_tail_kem(&mut self.inner, #input, &mut __hiss_payload)?;
                        let __hiss_payload = #support::claim(&self.inner, __hiss_payload);
                    },
                    quote!((__hiss_payload, #next_expr)),
                )
            } else {
                (
                    quote!(([u8; #n], #next_ty)),
                    quote! {
                        let mut __hiss_payload = [0u8; #n];
                        #support::recv_tail_kem(&mut self.inner, #input, &mut __hiss_payload)?;
                    },
                    quote!((__hiss_payload, #next_expr)),
                )
            }
        }
        None => (
            quote!(#next_ty),
            quote! {
                #support::recv_tail_kem(&mut self.inner, #input, &mut [])?;
                // Bound first: `Ok(split(..)?)` would trip
                // `clippy::needless_question_mark` in the caller's crate.
                let __hiss_next = #next_expr;
            },
            quote!(__hiss_next),
        ),
    };
    (ret_ty, tail, ok_expr)
}

// ── The staged first-message read ────────────────────────────────

/// Whether a received KEM message gets the staged `intro`/`complete` pair:
/// the first message, ending in the sender's static `s` — optionally
/// followed by a `psk` — where an `skem` to the reader's static precedes that
/// `s`. `intro` pays everything through the `s` (the `skem` decapsulation
/// with the reader's static key included); `complete` pays a trailing `psk`
/// and the tail. Ships for pqIK and pqIKpsk1. A first message whose `s`
/// travels in the clear (pqIN, pqIX) does not qualify: its one-shot read
/// performs no decapsulation, so there is nothing for a suspension to defer
/// that `read_message_1_with` and the next state's `claimed_static()` do not
/// already give. Later messages are excluded, as for DH, until something
/// needs them.
pub(super) fn split_read_on(msg: usize, line: &Line) -> bool {
    msg == 0
        && matches!(
            line.tokens.as_slice(),
            [.., (Tok::S, _)] | [.., (Tok::S, _), (Tok::Psk, _)]
        )
        && line.tokens[..intro_split(line)]
            .iter()
            .any(|(t, _)| *t == Tok::Skem)
}

/// The staged read of a qualifying KEM first message (see
/// [`split_read_on`]): `read_message_1_intro`, the owned mid-state, and its
/// consuming `complete` — the DH generator's shape, with the claimed static
/// as a `Claimed` value. The statements are the one-shot read's
/// ([`read_token_stmts`], [`recv_tail_arm`]) split at [`intro_split`], so
/// the transcript is the same.
fn gen_split_read(ctx: &Ctx<'_>, flow: &Flow, role: Role, msg: usize) -> TokenStream {
    let line = &ctx.input.messages[msg];
    let vis = &ctx.input.vis;
    let name = ctx.name;
    let state = ctx.state_ident(role, msg);
    let mid = format_ident!("{}{}Msg{}Intro", ctx.name, role.name(), msg + 1);
    let curve = ctx.curve;
    let pubkey = ctx.pubkey_ty();
    let inner_ty = ctx.inner_ty();
    let size = ctx.size_path(msg);
    let read_method = method_ident(false, msg);
    let intro_method = intro_ident(msg);
    let with_method = with_ident(msg);
    let tail_const = format_ident!("MSG{}_INTRO_TAIL", msg + 1);
    let next = next_state(ctx, flow, role, msg);
    let support = quote!(::hiss::noise::support);

    let split = intro_split(line);
    let prefix = &line.tokens[..split];
    let (intro_args, intro_stmts) = read_token_stmts(ctx, ReadStyle::Plain, prefix, true);
    let (complete_args, complete_stmts) =
        read_token_stmts(ctx, ReadStyle::Plain, &line.tokens[split..], false);
    let psk_late = psk_at_complete(line);
    let (unpaid, wait) = if psk_late {
        ("the pattern's `psk` and the message's tail", "wait")
    } else {
        ("the message's tail", "waits")
    };
    let proof_point = Flow::proof_point(ctx.input, role);
    // A `psk` anywhere in message 1 keys its tail, so a successful read
    // does show that the writer held the PSK chosen for it. When the `psk`
    // comes before the `s`, that PSK went to the intro, which already fails
    // on a wrong one: the sentence names the whole read, not `complete()`.
    let complete_shows = if psk_late {
        "; a successful `complete()` shows only that message 1 was written \
         with the PSK you chose"
    } else if has_tok(line, Tok::Psk) {
        "; a successful read shows only that message 1 was written with the \
         PSK you chose"
    } else {
        ""
    };

    let mut intro_doc = format!(
        "Begin reading handshake message 1 (`{}`) in two stages: the read \
         stops at the peer's claimed static key and hands control back, \
         instead of [`{with_method}`](Self::{with_method})'s closure deciding \
         inside the read. Token by token, this call performs:\n",
        line.render(),
    );
    for (tok, _) in prefix {
        if *tok == Tok::S {
            intro_doc.push_str(
                "\n* `s` — reads and decrypts the peer's static public key and \
                 validates it: returned as a **`Claimed`** key, and observable \
                 on the mid-state via `claimed_static()`",
            );
        } else {
            intro_doc.push_str(&format!("\n* {}", token_bullet(*tok, false, flow.one_way)));
        }
    }
    intro_doc.push_str(&format!(
        "\n\nThe `skem` decapsulation with our static key is paid here, before \
         the claimed identity is known. Still unpaid: {unpaid}, which {wait} in \
         the returned [`{mid}`]; it owns the message's remaining \
         [`{name}::{tail_const}`] bytes and borrows nothing. Continue with \
         [`complete`]({mid}::complete), or drop the mid-state to reject the \
         peer.\n\nThe key is a **claim**: in a KEM handshake nothing in message \
         1 proves the peer holds its private half, and `complete()` does not \
         either{complete_shows}. It is proven only when the peer sends under a \
         key that depends on our `skem` to it — for this pattern, \
         {proof_point}."
    ));
    if psk_late {
        intro_doc.push_str(&format!(
            "\n\nThis pattern's `psk` follows the `s`, so it is \
             [`complete`]({mid}::complete)'s argument: choose it once the \
             claimed identity is in hand. A wrong PSK fails `complete()`'s tag."
        ));
    }
    intro_doc.push_str(
        "\n\nOn failure this returns the error and yields neither the claimed \
         key nor a mid-state: an error from the KEM provider's decapsulation is \
         `HandshakeError::Crypto`, and anything about the message's bytes is \
         another variant.",
    );

    let mid_doc = format!(
        "**{name}** {} — suspended inside message 1 (`{}`), after its `s` and \
         before {unpaid}: created by [`{intro_method}`]({state}::{intro_method}), \
         finished by [`complete`](Self::complete).\n\nA self-contained owned \
         value: the handshake state plus the message's remaining \
         [`{name}::{tail_const}`] bytes. Dropping it abandons the handshake; key \
         material is scrubbed on drop by the handshake state's own `Drop` \
         implementations.",
        role.name().to_lowercase(),
        line.render(),
    );
    let claimed_doc = "The peer's static public key as message 1's `s` revealed \
                       it — a **claim**, proven only when the peer later sends \
                       under a key that depends on our `skem` to it. Use it to \
                       filter or to choose a PSK, never as an authenticated \
                       identity.";

    let (ret_ty, tail_stmts, ok_expr) = recv_tail_arm(ctx, msg, &next, quote!(&self.tail));
    let pays = if psk_late {
        "mixes the supplied `psk` into the key schedule, then decrypts and \
         verifies the message's tail"
    } else {
        "decrypts and verifies the message's tail"
    };
    let mut complete_doc = format!(
        "Finish reading message 1: {pays}.\n\nOn success this returns exactly \
         what the one-shot [`{read_method}`]({state}::{read_method}) would have — \
         the same transcript, so the handshake continues as if the read had not \
         been suspended. On failure it returns the error and yields neither \
         payload nor state."
    );
    if psk_late {
        complete_doc.push_str(
            " A wrong PSK fails this call's tag, exactly as it fails the one-shot \
             read.",
        );
    }

    quote! {
        impl<__HissCP> #state<__HissCP>
        where
            __HissCP: ::hiss::provider::KemProvider<#curve>,
        {
            #[doc = #intro_doc]
            pub fn #intro_method(
                mut self,
                message: &[u8; #size]
                #intro_args
            ) -> ::core::result::Result<(::hiss::noise::Claimed<#pubkey>, #mid<__HissCP>), ::hiss::noise::HandshakeError>
            {
                let __hiss_cursor = 0usize;
                #intro_stmts
                ::core::debug_assert_eq!(
                    __hiss_cursor + #name::#tail_const,
                    #size,
                    "message size bookkeeping"
                );
                let mut __hiss_tail = [0u8; #name::#tail_const];
                __hiss_tail.copy_from_slice(&message[__hiss_cursor..]);
                let __hiss_claimed = #support::claim(&self.inner, __hiss_remote_static);
                ::core::result::Result::Ok((__hiss_claimed, #mid { inner: self.inner, tail: __hiss_tail }))
            }
        }

        #[allow(dead_code)]
        #[doc = #mid_doc]
        #[must_use = "dropping this abandons the handshake; call `complete()` to finish reading message 1"]
        #vis struct #mid<__HissCP>
        where
            __HissCP: ::hiss::provider::CryptoKeyProvider<#curve>,
        {
            inner: #inner_ty,
            tail: [u8; #name::#tail_const],
        }

        impl<__HissCP> #mid<__HissCP>
        where
            __HissCP: ::hiss::provider::CryptoKeyProvider<#curve>,
        {
            #[doc = #claimed_doc]
            pub fn claimed_static(&self) -> ::hiss::noise::Claimed<&#pubkey> {
                #support::claimed_remote_static(&self.inner)
                    .expect("set by this message's `s` token; guaranteed by the state machine")
            }
        }

        impl<__HissCP> #mid<__HissCP>
        where
            __HissCP: ::hiss::provider::KemProvider<#curve>,
        {
            #[doc = #complete_doc]
            pub fn complete(
                mut self
                #complete_args
            ) -> ::core::result::Result<#ret_ty, ::hiss::noise::HandshakeError>
            {
                #complete_stmts
                #tail_stmts
                ::core::result::Result::Ok(#ok_expr)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(body: &str) -> NoiseInput {
        syn::parse_str(body).expect("pattern parses")
    }

    /// The generated items of a suite-mode KEM pattern, as one string; doc
    /// text sits inside it as `#[doc = "…"]` literals, one per paragraph
    /// group, so a sentence without a line break is found verbatim.
    fn expanded(body: &str) -> String {
        let input = parse(body);
        check_rules(&input).expect("a valid pattern");
        let suite = input.suite.as_ref().expect("suite mode");
        expand_suite(&input, suite).to_string()
    }

    const PQ_IK: &str = "pub PqIK as \"pqIK\"<MlKem768, ChaChaPoly, Blake2b> \
                         { <- s ... -> skem, e, s [8] <- ekem, skem }";
    const PQ_IKPSK1: &str = "pub PqIKpsk1 as \"pqIKpsk1\"<MlKem768, ChaChaPoly, Blake2b> \
                             { <- s ... -> skem, e, s, psk [8] <- ekem, skem }";
    /// Valid under the KEM rules and staged, but the responder is confirmed by
    /// handshake message 3, not by a transport record.
    const PQ_IK_THREE: &str = "pub PqIKthree as \"pqIKthree\"<MlKem768, ChaChaPoly, Blake2b> \
                               { <- s ... -> skem, e, s [8] <- ekem, skem [8] -> psk [8] }";
    const PQ_KX: &str = "pub PqKX as \"pqKX\"<MlKem768, ChaChaPoly, Blake2b> \
                         { -> s ... -> e [8] <- ekem, skem, s [8] -> skem [8] }";
    const PQ_XX: &str = "pub PqXX as \"pqXX\"<MlKem768, ChaChaPoly, Blake2b> \
                         { -> e [8] <- ekem, s [8] -> skem, s [8] <- skem [8] }";

    #[test]
    fn kem_staged_read_predicate() {
        for (body, staged) in [
            (PQ_IK, [true, false, false]),
            (PQ_IKPSK1, [true, false, false]),
            (PQ_IK_THREE, [true, false, false]),
            (
                "pub A as \"pqA\"<K, C, H> { <- s ... -> skem, e, psk, s <- ekem, skem }",
                [true, false, false],
            ),
            (
                "pub B as \"pqB\"<K, C, H> { -> e, s, psk <- ekem, skem }",
                [false, false, false],
            ),
            (
                "pub PqIN as \"pqIN\"<K, C, H> { -> e, s <- ekem, skem }",
                [false, false, false],
            ),
            (
                "pub PqIX as \"pqIX\"<K, C, H> { -> e, s <- ekem, skem, e, s -> skem }",
                [false, false, false],
            ),
            (
                "pub PqNK as \"pqNK\"<K, C, H> { <- s ... -> skem, e <- ekem }",
                [false, false, false],
            ),
            (
                "pub PqKK as \"pqKK\"<K, C, H> { -> s <- s ... -> skem, e <- ekem, skem }",
                [false, false, false],
            ),
            // Message 3 (`skem, s`) has the shape, but only message 1 stages.
            (PQ_XX, [false, false, false]),
        ] {
            let input = parse(body);
            // Every input is a valid pattern, so the predicate is exercised
            // only on what `noise!` would accept.
            check_rules(&input).expect(body);
            for (msg, line) in input.messages.iter().enumerate() {
                let want = staged.get(msg).copied().unwrap_or(false);
                assert_eq!(
                    split_read_on(msg, line),
                    want,
                    "{body}, message {}",
                    msg + 1
                );
            }
        }
    }

    #[test]
    fn kem_staged_docs_say_where_the_claim_is_proven() {
        // pqIK: pending responder — its first transport record.
        let ik = expanded(PQ_IK);
        assert!(ik.contains("is a **claim**"));
        assert!(ik.contains("and `complete()` does not either. It is proven"));
        assert!(ik.contains(
            "for this pattern, its first transport record, which the \
             `PendingTransport` this handshake completes into checks in `confirm()`."
        ));
        assert!(ik.contains(
            "// Completing proves nothing about the peer: its key stays a claim\\n\
             // until its first transport record."
        ));
        assert!(!ik.contains("written with the PSK"));
        assert!(ik.contains("which waits in"));
        assert!(ik.contains("The `skem` decapsulation with our static key is paid here"));

        // pqIKpsk1: completing shows PSK knowledge, and only that.
        let psk1 = expanded(PQ_IKPSK1);
        assert!(psk1.contains(
            "and `complete()` does not either; a successful `complete()` shows only \
             that message 1 was written with the PSK you chose. It is proven"
        ));
        assert!(psk1.contains(
            "// Completing shows only that message 1 was written with this PSK;\\n\
             // the peer's static key stays a claim until its first transport record."
        ));
        assert!(!psk1.contains("Completing proves nothing"));
        assert!(psk1.contains("which wait in"));
        assert!(psk1.contains("let (payload1, hs) = mid.complete(&psk)?;"));
        // The staged walkthrough follows the DH one: it decides with
        // `accept_peer` on the claim `intro` returned, in the open, and
        // takes no PSK lookup; the one-shot walkthrough keeps the lookup.
        assert!(psk1.contains("accept_peer(&claimed_peer)?;\\n"), "{psk1}");
        assert!(psk1.contains(
            "#     accept_peer: impl FnOnce(\\n\
             #         &::hiss::noise::Claimed<"
        ));
        assert!(!psk1.contains(
            "#     psk_for_peer: impl FnOnce(\\n\
             #         &::hiss::noise::Claimed<"
        ));
        assert!(psk1.contains(
            "#     psk_for_peer: impl FnOnce(\\n\
             #         ::hiss::noise::Claimed<&"
        ));
        assert!(ik.contains("accept_peer(&claimed_peer)?;\\n"), "{ik}");

        // A `psk` ahead of the `s`: the intro takes the PSK and already fails
        // on a wrong one, so the sentence names the whole read.
        let early = expanded(
            "pub PqEarly as \"pqEarly\"<MlKem768, ChaChaPoly, Blake2b> \
             { <- s ... -> skem, e, psk, s [8] <- ekem, skem }",
        );
        assert!(early.contains(
            "and `complete()` does not either; a successful read shows only \
             that message 1 was written with the PSK you chose. It is proven"
        ));
        assert!(
            !early.contains("a successful `complete()` shows"),
            "{early}"
        );

        // Three messages: proven by handshake message 3, no pending state.
        let three = expanded(PQ_IK_THREE);
        assert!(three.contains(
            "for this pattern, its handshake message 3, which `read_message_3` verifies"
        ));
        assert!(three.contains("until its message 3."));
        assert!(!three.contains("first transport record"), "{three}");
        assert!(!three.contains("PendingTransport"), "{three}");
        // Message 3 is the last one: the handshake completes, it does not go on.
        assert!(three.contains(
            "which `read_message_3` verifies; the handshake then completes into a \
             `Transport` with the key proven"
        ));
    }

    /// Every generated `claimed_static()`, on a handshake state (pqXX) and on
    /// a staged read's mid-state (pqIK), says its key is a claim, never an
    /// authenticated identity.
    #[test]
    fn claimed_static_doc_says_the_key_is_a_claim() {
        for body in [PQ_XX, PQ_IK] {
            let expansion = expanded(body);
            let mut seen = 0;
            for (at, _) in expansion.match_indices("pub fn claimed_static") {
                let before = &expansion[..at];
                let doc = &before[before.rfind("# [doc =").expect("a doc attribute")..];
                assert!(doc.contains("a **claim**"), "{doc}");
                assert!(doc.contains("never as an authenticated identity."), "{doc}");
                seen += 1;
            }
            assert!(seen > 0, "{expansion}");
        }
    }

    /// One Authentication bullet (or one sentence's tail) of the expansion
    /// string: the text from `start` to the end of its line — the next
    /// escaped newline or the end of the doc literal, whichever comes first —
    /// so each assertion is local to that bullet.
    fn bullet<'a>(text: &'a str, start: &str) -> &'a str {
        let at = text
            .find(start)
            .unwrap_or_else(|| panic!("{start:?} in {text}"));
        let rest = &text[at..];
        let end = [rest.find("\\n"), rest.find('"')]
            .into_iter()
            .flatten()
            .min()
            .unwrap_or(rest.len());
        &rest[..end]
    }

    #[test]
    fn kem_claimed_payloads_are_released_where_their_reader_completes() {
        const PENDING: &str = "with `vouch` on the `Transport` that \
                               `PendingTransport::confirm` returns, before any `split` \
                               or `into_datagram` (neither the split nor the datagram \
                               halves can vouch)";
        const COMPLETED: &str = "with the `Transport`'s `vouch` once the handshake \
                                 completes, before any `split` or `into_datagram` \
                                 (neither the split nor the datagram halves can vouch)";

        // pqIK: the responder reads msg 1 and ends pending.
        let ik = expanded(PQ_IK);
        let b = bullet(&ik, "The payload of message 1, read by the responder");
        assert!(b.contains(PENDING), "{b}");
        assert!(!b.contains("once the handshake completes"), "{b}");
        let b = bullet(
            &ik,
            "anyone could have sent it under that identity: release it",
        );
        assert!(b.contains(PENDING), "{b}");

        // Three messages: every role completes into a proven `Transport`.
        let three = expanded(PQ_IK_THREE);
        let b = bullet(&three, "The payload of message 1, read by the responder");
        assert!(b.contains(COMPLETED), "{b}");
        assert!(
            !three.contains("`PendingTransport::confirm` returns"),
            "{three}"
        );

        // pqKX: the responder reads msg 1 and completes into a `Transport`.
        let kx = expanded(PQ_KX);
        let b = bullet(&kx, "The payload of message 1, read by the responder");
        assert!(b.contains(COMPLETED), "{b}");
        assert!(!b.contains("PendingTransport"), "{b}");

        // pqXX: msg 2 is read by the initiator (proven `Transport`), msg 3 by
        // the responder (pending) — two bullets, two release paths, in the
        // order of their messages.
        let xx = expanded(PQ_XX);
        let two = bullet(&xx, "The payload of message 2, read by the initiator");
        assert!(two.contains(COMPLETED), "{two}");
        assert!(!two.contains("PendingTransport"), "{two}");
        let three = bullet(&xx, "The payload of message 3, read by the responder");
        assert!(three.contains(PENDING), "{three}");
        assert!(
            xx.find("The payload of message 2") < xx.find("The payload of message 3"),
            "bullets in message order"
        );
    }

    #[test]
    fn a_one_way_recipient_is_not_promised_a_message_it_never_sends() {
        const PROMISE: &str = "the next thing we send proves our static key to the peer";
        // pqN's recipient reads the `skem` and never sends (Noise §7.4).
        let n =
            expanded("pub PqN as \"pqN\"<MlKem768, ChaChaPoly, Blake2b> { <- s ... -> skem [8] }");
        let b = bullet(&n, "`skem` — reads (and decrypts)");
        assert!(b.contains("decapsulates it with our static key"), "{b}");
        assert!(b.contains("`HandshakeError::Crypto`"), "{b}");
        assert!(!n.contains(PROMISE), "{n}");
        assert!(n.contains("must never send"), "{n}");
        // An interactive reader of an `skem` sends next, under a key that
        // depends on it: there the promise holds, staged read included.
        for body in [PQ_IK, PQ_XX, PQ_KX] {
            let docs = expanded(body);
            let b = bullet(&docs, "`skem` — reads (and decrypts)");
            assert!(b.contains(PROMISE), "{body}: {b}");
        }
    }

    #[test]
    fn every_mention_of_the_spec_is_a_link() {
        const LINKED: &str =
            "[`docs/pqnoise.md`](https://github.com/primetype/hiss/blob/main/docs/pqnoise.md)";
        assert_eq!(PQNOISE_SPEC, LINKED);
        let marker: NoiseInput =
            syn::parse_str("pub PqNN as \"pqNN\" { -> e <- ekem }").expect("pattern parses");
        let marker = super::super::expand(&marker).to_string();
        // pqXX: a payload sent under a secret, a claimed one read; pqNN: one
        // read from an anonymous sender, which names the spec.
        let xx = expanded(PQ_XX);
        let nn = expanded(
            "pub PqNN as \"pqNN\"<MlKem768, ChaChaPoly, Blake2b> { -> e [8] <- ekem [8] }",
        );
        for (docs, sentence) in [
            (&marker, "what each step authenticates, are in hiss's "),
            (&xx, "are specified in hiss's "),
            (&xx, "see the pattern tables in hiss's "),
            (
                &nn,
                "those of this message's position in the handshake (see hiss's ",
            ),
        ] {
            assert!(
                docs.contains(&format!("{sentence}{LINKED}")),
                "{sentence}: {docs}"
            );
        }
        for docs in [&marker, &xx, &nn] {
            assert_eq!(
                docs.matches("`docs/pqnoise.md`").count(),
                docs.matches(LINKED).count(),
                "an unlinked mention: {docs}"
            );
        }
    }
}
