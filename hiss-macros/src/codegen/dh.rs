//! Classical (DH) patterns: the Noise rules `noise!` checks at expansion on
//! top of the type-level `WellFormed` fold.
//!
//! The fold (`hiss::noise::WellFormed`) is structural: every DH token
//! operates on keys already transmitted, no party sends `e` or `s` twice,
//! and the cipher ends keyed. It does not look at message order, which is
//! checked here first, on every pattern:
//!
//! * **Noise §7.1**: "The first actual handshake message is sent from the
//!   initiator to the responder. The next message is sent from the
//!   responder, the next from the initiator, and so on in alternating
//!   fashion." The generated API, the one-way completions (sender = the
//!   initiator, Noise §7.4) and the `# Usage` walkthroughs all rest on it.
//!   (The Bob-initiated notation of Noise §7.2 is not accepted: a pattern
//!   is written in canonical form.)
//!
//! Two further rules of the Noise specification (revision 34) are about
//! *encryption*, not structure, and are checked here too, in both marker
//! and suite mode:
//!
//! * **Noise §7.3 rule 4**, as the specification states it: "After
//!   performing a DH between a remote public key (either static or
//!   ephemeral) and the local static key, the local party must not call
//!   `ENCRYPT()` unless it has also performed a DH between its local
//!   ephemeral key and the remote public key."
//! * **Noise §9.3**, for patterns with a `psk` token: "A party may not send
//!   any encrypted data after it processes a `"psk"` token unless it has
//!   previously sent an ephemeral public key (an `"e"` token), either before
//!   or after the `"psk"` token."
//!
//! A party calls `ENCRYPT()` for an `s` it sends once the cipher is keyed,
//! for the payload that closes every message it sends once the cipher is
//! keyed (an empty payload included: its tag is an `ENCRYPT()` output), and
//! for every transport message it sends after the handshake. A one-way
//! pattern's recipient sends no transport message — `noise!` gives it a
//! receive-only `TransportRecv` — so its transport is not checked; that is
//! the reading of Noise §7.4 ("the recipient must not send any messages
//! using it", of the second `CipherState` from `Split()`).
//!
//! Both rules run only on a pattern the fold accepts. The fold is mirrored
//! here first ([`structurally_valid`]), so a structurally broken pattern is
//! reported at the token that breaks it (a DH over a key not yet sent, a
//! re-sent `e` or `s`) or, for a cipher never keyed, at the pattern's name,
//! rather than through a rule-4 consequence of the fault or through the
//! type-level notes of the `WellFormed` assertion. That assertion is still
//! generated, as the backstop should the mirror ever let through a pattern
//! the fold rejects.

use proc_macro2::Span;

use super::Role;
use crate::parse::{Dir, Line, NoiseInput, Tok};

/// Where a message sits, for diagnostics: "msg 2 (`<-`)".
fn at(msg: usize, line: &Line) -> String {
    format!("msg {} (`{}`)", msg + 1, line.dir.arrow())
}

/// Where a line sits, a pre-message included: "msg 2 (`<-`)", "a
/// pre-message (`<-`)".
fn place(msg: Option<usize>, line: &Line) -> String {
    match msg {
        Some(msg) => at(msg, line),
        None => format!("a pre-message (`{}`)", line.dir.arrow()),
    }
}

/// The structural fold `WellFormed` applies, with the error at the token
/// that breaks it: every DH token's two keys already available, no party
/// sending `e` or `s` twice (pre-messages included), and the cipher keyed
/// by the end. A mirror of `hiss::noise::well_formed`, kept to its letter:
/// it accepts exactly what the fold accepts, and the generated `WellFormed`
/// assertion stays as the backstop.
pub(super) fn structurally_valid(input: &NoiseInput) -> syn::Result<()> {
    // [initiator, responder] × [e, s]: where each key was sent, `None`
    // inside for a pre-message.
    let mut sent: [[Option<Option<usize>>; 2]; 2] = [[None; 2]; 2];
    let mut keyed = false;
    let lines = input.pre_messages.iter().map(|line| (None, line)).chain(
        input
            .messages
            .iter()
            .enumerate()
            .map(|(m, line)| (Some(m), line)),
    );
    for (msg, line) in lines {
        let w = Role::writer_of(line);
        for (tok, span) in &line.tokens {
            // The keys a DH token consumes, initiator's first: (role, slot),
            // slot 0 the ephemeral and 1 the static.
            let keys = match tok {
                Tok::E | Tok::S => {
                    let (slot, name) = if *tok == Tok::S {
                        (1, "static key `s`")
                    } else {
                        (0, "ephemeral key `e`")
                    };
                    if let Some(first) = sent[w.idx()][slot] {
                        // The parser already rejects a key twice in one
                        // message, so only two pre-message lines can repeat
                        // at the same place.
                        let repeat = match (first, msg) {
                            (None, None) => "twice in the pre-messages".to_string(),
                            (a, b) => format!(
                                "again at {}, after {}",
                                place(b, line),
                                match a {
                                    Some(a) => format!("msg {}", a + 1),
                                    None => "a pre-message".to_string(),
                                }
                            ),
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
                    sent[w.idx()][slot] = Some(msg);
                    continue;
                }
                Tok::Ee => [(Role::Initiator, 0), (Role::Responder, 0)],
                Tok::Es => [(Role::Initiator, 0), (Role::Responder, 1)],
                Tok::Se => [(Role::Initiator, 1), (Role::Responder, 0)],
                Tok::Ss => [(Role::Initiator, 1), (Role::Responder, 1)],
                Tok::Psk => {
                    keyed = true;
                    continue;
                }
                Tok::Ekem | Tok::Skem => {
                    unreachable!("the parser keeps KEM tokens out of a DH pattern")
                }
            };
            if let Some(&(role, slot)) = keys
                .iter()
                .find(|(role, slot)| sent[role.idx()][*slot].is_none())
            {
                let who = role.word();
                let missing = if slot == 1 {
                    format!(
                        "the {who}'s static key is not known yet; add `{} s` as a \
                         pre-message or have the {who} send `s` earlier",
                        role.send_dir().arrow(),
                    )
                } else {
                    format!(
                        "the {who}'s ephemeral key is not known yet; have the {who} send \
                         `e` earlier"
                    )
                };
                return Err(syn::Error::new(
                    *span,
                    format!(
                        "`{}` at {}: {missing}. A DH takes two keys already sent, or, \
                         for a static, known from a pre-message (Noise §7.3 rule 1)",
                        tok.noise_name(),
                        place(msg, line),
                    ),
                ));
            }
            keyed = true;
        }
    }
    if !keyed {
        return Err(syn::Error::new(
            input.name.span(),
            format!(
                "`{}` never keys the cipher: it has no DH token (`ee`, `es`, `se`, `ss`) and \
                 no `psk`, so its transport keys would derive only from the public protocol \
                 name, with neither confidentiality nor authentication; add a DH token",
                input.name,
            ),
        ));
    }
    Ok(())
}

/// Noise §7.1: the first handshake message is the initiator's, and the two
/// parties then alternate. Checked on every pattern, structurally valid or
/// not, with the error at the first token of the first message out of turn.
fn check_alternation(input: &NoiseInput) -> syn::Result<()> {
    for (msg, line) in input.messages.iter().enumerate() {
        let expected = if msg % 2 == 0 {
            Dir::ToResponder
        } else {
            Dir::ToInitiator
        };
        if line.dir != expected {
            // A first message written `<-` is most likely a Bob-initiated
            // spelling (Noise §7.2): say how to convert it.
            let convert = if msg == 0 {
                "; to convert a Bob-initiated pattern (Noise §7.2), reverse every arrow \
                 and swap `es` with `se`"
            } else {
                ""
            };
            return Err(syn::Error::new(
                line.tokens[0].1,
                format!(
                    "{}: Noise handshake messages alternate, starting with the initiator \
                     (`->`, `<-`, `->`, …); this message must be `{}`. Noise §7.1: \"The \
                     first actual handshake message is sent from the initiator to the \
                     responder. The next message is sent from the responder, the next from \
                     the initiator, and so on in alternating fashion.\" `noise!` takes a \
                     pattern in canonical (Alice-initiated) form only{}",
                    at(msg, line),
                    expected.arrow(),
                    convert
                ),
            ));
        }
    }
    Ok(())
}

/// The DHs a party has performed, by the keys involved.
#[derive(Clone, Copy, Default)]
struct Dhs {
    /// DH(local static, remote ephemeral), and the token that did it.
    s_re: Option<(Tok, usize)>,
    /// DH(local static, remote static) — `ss` — and its message.
    s_rs: Option<(Tok, usize)>,
    /// DH(local ephemeral, remote ephemeral) — `ee`.
    e_re: bool,
    /// DH(local ephemeral, remote static).
    e_rs: bool,
}

/// The rule-4 counterpart a party needs for each static DH: the token that
/// performs DH(local ephemeral, same remote key) for that party.
fn counterpart(role: Role, static_dh: Tok) -> Tok {
    match (role, static_dh) {
        // DH(s, re): the initiator's `se`, the responder's `es` → `ee`.
        (_, Tok::Se | Tok::Es) => Tok::Ee,
        // DH(s, rs) = `ss` → the initiator's `es`, the responder's `se`.
        (Role::Initiator, Tok::Ss) => Tok::Es,
        (Role::Responder, Tok::Ss) => Tok::Se,
        _ => unreachable!("only static DH tokens have a rule-4 counterpart"),
    }
}

/// What a party is encrypting, for the diagnostic.
enum Encrypting {
    Static,
    Payload,
    Transport,
}

/// Check a DH pattern's message order against Noise §7.1, then its
/// structure against the `WellFormed` fold, then Noise §7.3 rule 4 and, if
/// it has a `psk`, Noise §9.3. See the module docs.
pub(super) fn check_rules(input: &NoiseInput) -> syn::Result<()> {
    check_alternation(input)?;
    structurally_valid(input)?;
    let has_psk = input.has_psk();
    let mut dhs = [Dhs::default(); 2];
    let mut e_sent = [false; 2];
    let mut psk_at: Option<usize> = None;
    let mut keyed = false;

    let check = |role: Role,
                 dhs: &[Dhs; 2],
                 e_sent: &[bool; 2],
                 psk_at: Option<usize>,
                 what: Encrypting,
                 msg: Option<(usize, &Line)>,
                 span: Span|
     -> syn::Result<()> {
        let d = dhs[role.idx()];
        let place = match msg {
            Some((msg, line)) => format!("{}: ", at(msg, line)),
            None => String::new(),
        };
        let what = match what {
            Encrypting::Static => "encrypts its static key `s`",
            Encrypting::Payload => "encrypts this message's payload",
            Encrypting::Transport => "completes the handshake to send transport messages",
        };
        let rule4 = [(d.s_re, d.e_re), (d.s_rs, d.e_rs)].into_iter().find_map(
            |(static_dh, ephemeral_dh)| match static_dh {
                Some(dh) if !ephemeral_dh => Some(dh),
                _ => None,
            },
        );
        if let Some((dh, dh_msg)) = rule4 {
            let need = counterpart(role, dh);
            let remote = match dh {
                Tok::Ss => "static",
                _ => "ephemeral",
            };
            return Err(syn::Error::new(
                span,
                format!(
                    "{place}the {who} {what} after `{dh}` (msg {dh_at}: a DH between its static \
                     key and the {other}'s {remote} key) without `{need}` (a DH between its own \
                     ephemeral key and the {other}'s {remote} key): its keys carry no contribution \
                     of its own ephemeral, so a replayed or chosen {other} message would make it \
                     reuse key and nonce. Noise §7.3 rule 4: \"After performing a DH between a remote \
                     public key (either static or ephemeral) and the local static key, the local \
                     party must not call ENCRYPT() unless it has also performed a DH between its \
                     local ephemeral key and the remote public key.\" Add `{need}` before this \
                     point",
                    who = role.word(),
                    dh = dh.noise_name(),
                    dh_at = dh_msg + 1,
                    other = role.peer().word(),
                    need = need.noise_name(),
                ),
            ));
        }
        if let Some(psk_msg) = psk_at
            && !e_sent[role.idx()]
        {
            return Err(syn::Error::new(
                span,
                format!(
                    "{place}the {who} {what} after the `psk` (msg {psk}) without having sent an \
                     ephemeral key `e`: its keys then depend only on the PSK and on values it did \
                     not choose, so they repeat whenever those do (a replayed {other} message, \
                     another handshake under the same PSK), reusing key and nonce. Noise \
                     §9.3: \"A party may not send any encrypted data after it processes a \
                     \"psk\" token unless it has previously sent an ephemeral public key (an \
                     \"e\" token), either before or after the \"psk\" token.\" Have the {who} \
                     send `e` before this point",
                    who = role.word(),
                    psk = psk_msg + 1,
                    other = role.peer().word(),
                ),
            ));
        }
        Ok(())
    };

    for (msg, line) in input.messages.iter().enumerate() {
        let w = Role::writer_of(line);
        for (tok, span) in &line.tokens {
            let (i, r) = (Role::Initiator.idx(), Role::Responder.idx());
            match tok {
                Tok::E => {
                    e_sent[w.idx()] = true;
                    if has_psk {
                        keyed = true;
                    }
                }
                Tok::S => {
                    if keyed {
                        check(
                            w,
                            &dhs,
                            &e_sent,
                            psk_at,
                            Encrypting::Static,
                            Some((msg, line)),
                            *span,
                        )?;
                    }
                }
                Tok::Psk => {
                    psk_at.get_or_insert(msg);
                    keyed = true;
                }
                Tok::Ee => {
                    dhs[i].e_re = true;
                    dhs[r].e_re = true;
                    keyed = true;
                }
                Tok::Es => {
                    // DH(initiator e, responder s).
                    dhs[i].e_rs = true;
                    dhs[r].s_re.get_or_insert((Tok::Es, msg));
                    keyed = true;
                }
                Tok::Se => {
                    // DH(initiator s, responder e).
                    dhs[i].s_re.get_or_insert((Tok::Se, msg));
                    dhs[r].e_rs = true;
                    keyed = true;
                }
                Tok::Ss => {
                    dhs[i].s_rs.get_or_insert((Tok::Ss, msg));
                    dhs[r].s_rs.get_or_insert((Tok::Ss, msg));
                    keyed = true;
                }
                Tok::Ekem | Tok::Skem => {
                    unreachable!("the parser keeps KEM tokens out of a DH pattern")
                }
            }
        }
        if keyed {
            // The payload closing the message: the declared length if there
            // is one, else the message's last token.
            let span = match line.payload {
                Some(payload) => payload.span,
                None => line
                    .tokens
                    .last()
                    .map(|(_, s)| *s)
                    .expect("a message has tokens"),
            };
            check(
                w,
                &dhs,
                &e_sent,
                psk_at,
                Encrypting::Payload,
                Some((msg, line)),
                span,
            )?;
        }
    }

    // Transport: every party that will send transport messages. A one-way
    // pattern's recipient gets a receive-only transport and sends nothing.
    let one_way = input.messages.len() == 1;
    for role in [Role::Initiator, Role::Responder] {
        if one_way && role != Role::writer_of(&input.messages[0]) {
            continue;
        }
        check(
            role,
            &dhs,
            &e_sent,
            psk_at,
            Encrypting::Transport,
            None,
            input.name.span(),
        )?;
    }
    Ok(())
}

/// Where, after a read that reveals the peer's `s`, the peer first proves
/// it holds that key resistantly to key-compromise impersonation: the
/// first thing it encrypts after a DH between that static and the reader's
/// ephemeral.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Later {
    /// Handshake message `n` (0-based), written by the peer.
    Message(usize),
    /// The peer's first transport message.
    FirstTransport,
    /// Never, in this handshake.
    Never,
}

/// What a completed read of message `msg`, which carries the writer's `s`,
/// proves about that static key (Noise §7.7's source properties).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum StaticProof {
    /// The message's own payload is encrypted after a DH between this
    /// static and the reader's ephemeral: source property 2, resistant to
    /// key-compromise impersonation.
    Now,
    /// Only `ss` stands behind the key: source property 1, forgeable by
    /// anyone holding the reader's own static private key; `replayable`
    /// when the reader had sent no ephemeral before this message.
    Ss { replayable: bool, later: Later },
    /// No DH with this static yet: a claim.
    Claim { later: Later },
}

/// Classify the read of message `msg` (which must carry the writer's `s`).
/// Conservative where the spec is: an `ss` that arrives only after this
/// message is not counted (the key is then reported as a claim until the
/// KCI-resistant proof), and a reader's pre-message ephemeral does not
/// count against replay.
pub(super) fn static_proof(input: &NoiseInput, msg: usize) -> StaticProof {
    let line = &input.messages[msg];
    let writer = Role::writer_of(line);
    // DH(writer's static, reader's ephemeral).
    let strong = match writer {
        Role::Initiator => Tok::Se,
        Role::Responder => Tok::Es,
    };
    let after_s: Vec<Tok> = line
        .tokens
        .iter()
        .map(|(t, _)| *t)
        .skip_while(|t| *t != Tok::S)
        .collect();
    if after_s.contains(&strong) {
        return StaticProof::Now;
    }
    let mut dh_done = false;
    let mut later = Later::Never;
    for (j, l) in input.messages.iter().enumerate().skip(msg + 1) {
        if l.tokens.iter().any(|(t, _)| *t == strong) {
            dh_done = true;
        }
        if dh_done && Role::writer_of(l) == writer {
            later = Later::Message(j);
            break;
        }
    }
    if dh_done && later == Later::Never {
        later = Later::FirstTransport;
    }
    if after_s.contains(&Tok::Ss) {
        let reader = writer.peer();
        let replayable = !input.messages[..msg]
            .iter()
            .any(|l| Role::writer_of(l) == reader && l.tokens.iter().any(|(t, _)| *t == Tok::E));
        StaticProof::Ss { replayable, later }
    } else {
        StaticProof::Claim { later }
    }
}

fn later_sentence(later: Later, kci: bool) -> String {
    let how = if kci {
        "resistantly to key-compromise impersonation "
    } else {
        ""
    };
    match later {
        Later::Message(n) => format!(
            "The peer proves it holds the key {how}with message {}.",
            n + 1
        ),
        Later::FirstTransport => {
            format!("The peer proves it holds the key {how}with its first transport message.")
        }
        Later::Never => "This handshake never proves more.".to_string(),
    }
}

/// Whether a `psk` has been mixed by the end of message `msg`: an `ss`
/// forger then needs the PSK as well.
fn psk_by(input: &NoiseInput, msg: usize) -> bool {
    input.messages[..=msg]
        .iter()
        .any(|l| l.tokens.iter().any(|(t, _)| *t == Tok::Psk))
}

/// Rustdoc prose for a read that reveals the peer's `s`: what completing
/// it proves about the key, and when the peer proves more.
pub(super) fn static_proof_doc(input: &NoiseInput, msg: usize) -> String {
    let psk = if psk_by(input, msg) {
        " and the PSK"
    } else {
        ""
    };
    match static_proof(input, msg) {
        StaticProof::Now => "**What a completed read proves.** The message's payload \
             is encrypted after a DH between this static key and your \
             ephemeral key, so a completed read proves the peer holds its \
             private key, resistantly to key-compromise impersonation (Noise \
             §7.7, source property 2). Whether you trust the key is still \
             yours to decide."
            .to_string(),
        StaticProof::Ss { replayable, later } => format!(
            "**What a completed read proves.** Only this message's `ss` stands \
             behind the key: sender authentication vulnerable to \
             key-compromise impersonation (Noise §7.7, source property 1) — \
             anyone holding your own static private key{psk} can forge \
             it{}. {}",
            if replayable {
                ", and the message can be replayed to you, since it carries no \
                 ephemeral key of yours"
            } else {
                ""
            },
            match later {
                Later::Never => "This handshake proves nothing more about the peer.".to_string(),
                l => later_sentence(l, true),
            },
        ),
        StaticProof::Claim { later } => format!(
            "**What a completed read proves.** Nothing about this key: no DH \
             with it has been performed yet, so an active attacker{} can \
             send any static key here. {}",
            if psk.is_empty() {
                ""
            } else {
                " who knows the PSK"
            },
            match later {
                Later::Never => "This handshake never proves the peer holds the key.".to_string(),
                l => later_sentence(l, false),
            },
        ),
    }
}

/// Walkthrough comment lines (each ending in `\n`) for a read that reveals
/// the peer's `s`: [`static_proof_doc`] in brief.
pub(super) fn static_proof_comment(input: &NoiseInput, msg: usize) -> String {
    let later_line = |later: Later, how: &str, never: &str| match later {
        Later::Message(n) => format!(
            "// The peer proves it holds it{how} with message {}.\n",
            n + 1
        ),
        Later::FirstTransport => {
            format!("// The peer proves it holds it{how} with its first transport message.\n")
        }
        Later::Never => format!("// {never}\n"),
    };
    let psk = if psk_by(input, msg) {
        " and the PSK"
    } else {
        ""
    };
    match static_proof(input, msg) {
        StaticProof::Now => "// This message proves the peer holds this key: a DH between it and\n\
             // your ephemeral key.\n"
            .to_string(),
        StaticProof::Ss { replayable, later } => {
            let mut out = format!(
                "// Only this message's `ss` stands behind this key: anyone holding your\n\
                 // own static private key{psk} can forge it",
            );
            out.push_str(if replayable {
                ", and a replay of it is accepted.\n"
            } else {
                ".\n"
            });
            out.push_str(&later_line(
                later,
                " (KCI-resistantly)",
                "This handshake proves nothing more.",
            ));
            out
        }
        StaticProof::Claim { later } => {
            let mut out = String::from(if psk.is_empty() {
                "// Nothing proves this key yet: an active attacker can send any static\n\
                 // key here.\n"
            } else {
                "// Nothing proves this key yet: an active attacker who knows the PSK\n\
                 // can send any static key here.\n"
            });
            out.push_str(&later_line(
                later,
                "",
                "This handshake never proves the peer holds it.",
            ));
            out
        }
    }
}
