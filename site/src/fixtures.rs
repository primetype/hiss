//! Frozen handshake traces and per-pattern UI metadata for the wizard.
//!
//! The trace table (`fixtures_data.in`) is **generated** by
//! `tests/fixtures.rs`: every byte was produced by hiss itself, over the
//! eight PQNoise patterns the wizard can show (six outcomes plus the pqXK
//! and pqIX alternates), with fixed RNG seeds so regeneration is
//! deterministic. So are the `noise!` declarations shown, the per-token
//! sizes and the pending side. The pinning test (`fixtures_match_hiss`)
//! re-runs hiss and fails if the committed table drifts — the deploy
//! workflow runs it before every build, so nothing on the page can silently
//! stop being true.

/// Who sends a handshake message, from the visitor's ("you") perspective.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Dir {
    ToPeer,
    FromPeer,
}

/// A party: "you" are the initiator, the "peer" the responder.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Side {
    You,
    Peer,
}

/// One handshake message: its tokens, real wire size, the bytes each token
/// takes, and the first 8 and last 4 bytes hiss actually produced.
pub struct Msg {
    pub dir: Dir,
    pub tokens: &'static str,
    pub size: usize,
    /// Per token, e.g. `skem 1088 · e 1184 · s 1184+16 · tag 16`.
    pub fields: &'static str,
    pub preview: &'static str,
}

/// One pattern's frozen trace.
pub struct Fixture {
    pub name: &'static str,
    /// The `noise!` body, rendered after a highlighted `hiss::noise!` — the
    /// tokens hiss compiled for this trace.
    pub decl: &'static str,
    /// The pre-message line (`<- s`), if the pattern has one.
    pub pre: Option<&'static str>,
    /// The side that completes into a `PendingTransport` and confirms on
    /// its peer's first transport record, if any.
    pub pending: Option<Side>,
    pub msgs: &'static [Msg],
    /// Preview of the session id both transports derived (asserted equal).
    pub session: &'static str,
    /// Ciphertext previews of a real transport exchange ("ping" / "pong").
    pub ping_ct: &'static str,
    pub pong_ct: &'static str,
    /// `Transport::OVERHEAD` — the per-record authentication-tag cost.
    pub overhead: usize,
}

include!("fixtures_data.in");

/// A pattern that also satisfies the visitor's answers, with the trade-off
/// that would make someone prefer it. The name doubles as the lookup key
/// into [`INFO`]/[`FIXTURES`] — every alternate is selectable in the result
/// card, so it must have both.
pub struct Alt {
    pub name: &'static str,
    pub note: &'static str,
}

/// A compiler diagnostic shown on a pattern's card: what hiss says when the
/// pattern is cut short.
pub struct Diag {
    pub intro: &'static str,
    pub text: &'static str,
    pub caption: &'static str,
}

/// Per-pattern editorial metadata, rendered as the result card
/// (hand-written; the *claims* here follow docs/pqnoise.md's pattern,
/// forward-secrecy and token tables, and `tests/claims.rs` checks the
/// pending side, the `Claimed` payloads, the `read_message_N_with` hooks and
/// which statics travel in the clear against the generated types; every
/// *number* rendered next to them comes from the pinned fixture).
///
/// The card shows a little and discloses the rest: the summary, the cost,
/// what you get and the cautions that matter most are always visible; the
/// full-length cautions sit behind "All cautions, in full", and the API
/// notes, declaration and trace behind "In your code, and the real bytes".
///
/// In every string, "you" are the side opening the connection and "the
/// peer" the side answering. Text between backticks renders as code.
pub struct Info {
    pub name: &'static str,
    /// One plain sentence under the pattern's name: who ends up
    /// authenticated, and what must be arranged in advance.
    pub summary: &'static str,
    /// "What you get": positive facts only, at most three. The pattern's
    /// cost — messages and bytes — is added from the fixture.
    pub gets: &'static [&'static str],
    /// "Before you rely on it", always shown: at most three short cautions,
    /// the ones that matter most when choosing, in the reserved warning
    /// colour.
    pub cautions: &'static [&'static str],
    /// "All cautions, in full", behind a disclosure: the remaining cautions
    /// and the full sentence behind every shortened one.
    /// `copy::EVERY_CARD` is appended to it on every card.
    pub more: &'static [&'static str],
    /// "In your code": how hiss surfaces the pattern, behind the second
    /// disclosure with the declaration and the trace.
    pub code: &'static [&'static str],
    pub alternates: &'static [Alt],
    /// Shown on the page (section 2), not on the card.
    pub diag: Option<Diag>,
}

/// `noise!`'s rejection of pqNX cut after message 2 — validity rule 4. The
/// exact file hiss's `ui_pq` trybuild test pins.
const RULE4_DIAG: &str = include_str!("../../tests/ui_pq/rule4_unconfirmable_static.stderr");

// The cautions every pattern shares, which close every card's "All
// cautions, in full", are `copy::EVERY_CARD`: gated lines, resolved at build
// time.

const MSG1_CLEAR: &str =
    "Message 1 is not encrypted: put nothing in its payload that needs to stay secret.";
const REPLAY_MSG1: &str = "Your message-1 payload can be replayed: anyone who records message 1 \
     can send it to the peer again.";
const NO_FS_MSG1: &str = "If the peer's private key is ever stolen, anyone who recorded message \
     1 can read its payload (no forward secrecy).";
/// pqNK, pqIK, pqXK: message 1 opens with a clear `skem` ciphertext made
/// for the peer's static (docs/pqnoise.md, token table and "Identity
/// hiding").
const WHICH_PEER: &str =
    "Message 1 may reveal which peer you are contacting: this has not been analysed.";
const WHICH_PEER_MORE: &str = "The peer's public key itself is not sent, but message 1 carries, \
     in the clear, a ciphertext made for that key.";
const WHICH_PEER_FULL: &str = "Message 1 may reveal which peer you are contacting: the peer's \
     public key itself is not sent, but message 1 carries, in the clear, a ciphertext made for \
     that key, and whether that reveals the peer has not been analysed.";
const SELF_ANON: &str = "You stay anonymous: no long-term key of yours is sent.";
const PEER_PROVEN_MSG2: &str =
    "The peer proves, with its reply in message 2, that it holds the key you already have.";
const YOU_PROVE_AFTER: &str = "You prove your key with your first message after the handshake.";
/// Where the peer's handshake ends pending, the card's first use of the term.
const PEER_PENDING: &str = "The peer's handshake ends pending: it is done, but your key is not \
     yet proven to the peer. The peer holds a `PendingTransport` until `confirm` checks your \
     first message after the handshake and returns a `Transport`.";
/// Where your handshake ends pending, the card's first use of the term.
const YOU_PENDING: &str = "Your handshake ends pending: it is done, but the peer's key is not \
     yet proven to you. You hold a `PendingTransport` until `confirm` checks the peer's first \
     message after the handshake and returns a `Transport`.";
/// The responder's weak forward secrecy where it encapsulates to your
/// static: pqXN, pqXX and pqXK (messages 1 and 3 forged in your name).
const PEER_MSG4_WEAK_FS: &str = "If an active attacker impersonates you in messages 1 and 3 \
     and later steals your private key, it can read the peer's message 4 and anything the peer \
     sends before your first message after the handshake (weak forward secrecy).";
const PEER_MSG4_WEAK_FS_SHORT: &str = "What the peer sends from message 4 until your first \
     message after the handshake has only weak forward secrecy.";
/// The initiator's weak forward secrecy where it encapsulates to the
/// peer's static: pqNX and pqIX (message 2 forged in the peer's name).
const YOUR_MSG3_WEAK_FS: &str = "If an active attacker impersonates the peer in message 2 and \
     later steals the peer's private key, it can read your message 3 and anything you send \
     before the peer's first message after the handshake (weak forward secrecy).";
/// The responder's message 2 where it encapsulates to your static in
/// message 1's wake: pqIX (pqIK adds its pending sends).
const PEER_MSG2_WEAK_FS: &str = "If an active attacker impersonates you in message 1 and later \
     steals your private key, it can read the peer's message 2 (weak forward secrecy).";
/// pqNX and pqIX. Encrypted to whoever sent message 1, so hidden from a
/// passive watcher only, not from whoever opens a connection.
const PEER_KEY_MSG2: &str = "The peer's public key travels encrypted in message 2, hidden from \
     anyone who only watches the traffic.";

pub static INFO: &[Info] = &[
    Info {
        name: "pqNN",
        summary: "An encrypted channel with whoever answers: no one is authenticated, and \
                  nothing is arranged in advance.",
        gets: &[
            "Encryption against a passive eavesdropper, who records the traffic but does not \
             tamper with it.",
            "No keys to ship, store or exchange beforehand.",
            "Both sides hold a ready channel as soon as the handshake ends.",
        ],
        cautions: &[
            "It authenticates no one, so it stops only a passive eavesdropper: an attacker who \
             intercepts the connection can answer in the peer's place.",
            "Use it only with authentication added on top, or pick pqXX (the next tab), which \
             also needs nothing arranged in advance.",
            MSG1_CLEAR,
        ],
        more: &[],
        code: &[],
        alternates: &[Alt {
            name: "pqXX",
            note: "both sides are authenticated, still with nothing arranged in advance.",
        }],
        diag: None,
    },
    Info {
        name: "pqNK",
        summary: "The peer is authenticated against a public key you already hold, and you \
                  stay anonymous.",
        gets: &[
            "The peer proves its key with its reply, message 2.",
            SELF_ANON,
            "Data can go out in message 1, already encrypted to the peer's key.",
        ],
        cautions: &[REPLAY_MSG1, NO_FS_MSG1, WHICH_PEER],
        more: &[WHICH_PEER_MORE],
        code: &[
            "Neither side ends pending: both hold a ready `Transport` as soon as the \
                 handshake ends.",
        ],
        alternates: &[
            Alt {
                name: "pqNX",
                note: "the peer's key arrives during the handshake instead, and the peer proves \
                       it only after the handshake.",
            },
            Alt {
                name: "pqXX",
                note: "you are authenticated too.",
            },
        ],
        diag: None,
    },
    Info {
        name: "pqNX",
        summary: "The peer is authenticated by a public key it sends during the handshake for \
             your code to check, and you stay anonymous.",
        gets: &[
            "The peer is authenticated without you holding its key beforehand, and proves it \
             with its first message after the handshake.",
            PEER_KEY_MSG2,
            SELF_ANON,
        ],
        cautions: &[
            "Nothing checks the peer's key for you: your code must compare it with something \
             you trust.",
            "Your message 3, and what you send until the peer proves its key, has only weak \
             forward secrecy.",
            MSG1_CLEAR,
        ],
        more: &[YOUR_MSG3_WEAK_FS],
        code: &[
            "`read_message_2_with` hands your code the peer's key, to check before the \
             handshake goes on.",
            YOU_PENDING,
            "Message 2's payload arrives as `Claimed`, from a peer not yet proven. Act on it \
             only once `vouch` on the confirmed `Transport` releases it.",
        ],
        alternates: &[
            Alt {
                name: "pqNK",
                note: "ship the peer's key in advance instead, and the peer is proven during \
                       the handshake.",
            },
            Alt {
                name: "pqXX",
                note: "you are authenticated too.",
            },
        ],
        diag: Some(Diag {
            intro: "Cut it after message 2 and the peer never has to prove its key. hiss \
                    refuses to compile that:",
            text: RULE4_DIAG,
            caption: "The noise! diagnostic, pinned verbatim by a trybuild test in hiss \
                      (tests/ui_pq/rule4_unconfirmable_static.stderr).",
        }),
    },
    Info {
        name: "pqXN",
        summary: "You are authenticated to the peer, the peer stays anonymous, and nothing is \
                  arranged in advance.",
        gets: &[
            "The peer receives your public key to accept or reject, and you prove it is yours \
             with your first message after the handshake.",
            "Your public key travels encrypted in message 3, hidden from anyone who only \
             watches the traffic.",
            "No keys to ship or exchange beforehand.",
        ],
        cautions: &[
            "The peer is never authenticated, so whoever answers learns your public key. Be \
             sure that is really what you want.",
            PEER_MSG4_WEAK_FS_SHORT,
            MSG1_CLEAR,
        ],
        more: &[PEER_MSG4_WEAK_FS],
        code: &[
            "`read_message_3_with` hands the peer's code your key, to accept or reject.",
            PEER_PENDING,
            "Your message-3 payload reaches the peer as `Claimed`, from a sender not yet \
             proven. The peer should act on it only once `vouch` on its confirmed `Transport` \
             releases it.",
        ],
        alternates: &[Alt {
            name: "pqXX",
            note: "the peer is authenticated too, which is almost always what you want.",
        }],
        diag: None,
    },
    Info {
        name: "pqXX",
        summary: "Both sides are authenticated with nothing arranged in advance: each sends \
                  its public key during the handshake, and the other side's code checks it.",
        gets: &[
            "The peer proves its key with message 4, the last handshake message.",
            "You prove yours with your first message after the handshake.",
            "Both public keys travel encrypted, hidden from anyone who only watches the \
             traffic.",
        ],
        cautions: &[
            "If your code accepts an impostor's key in message 2, the impostor learns your \
             public key from message 3.",
            "Your message 3, and what the peer sends from message 4 until your first message \
             after the handshake, have only weak forward secrecy.",
            MSG1_CLEAR,
        ],
        more: &[
            "Your public key goes out in message 3, before the peer has proven its own.",
            "If an active attacker impersonates the peer in message 2 and later steals the \
             peer's private key, it can read your message 3, your public key included (weak \
             forward secrecy).",
            PEER_MSG4_WEAK_FS,
        ],
        code: &[
            "`read_message_2_with` and `read_message_3_with` hand each side the other's key, \
             to accept or reject.",
            PEER_PENDING,
            "The payloads of messages 2 and 3 arrive as `Claimed`, from a sender not yet \
             proven. Act on each only after its sender is proven, when `vouch` releases it.",
        ],
        alternates: &[
            Alt {
                name: "pqIX",
                note: "the peer proves its key only after the handshake.",
            },
            Alt {
                name: "pqIK",
                note: "the peer's key is shipped in advance, so the handshake is shorter.",
            },
        ],
        diag: None,
    },
    Info {
        name: "pqIK",
        summary: "Both sides are authenticated, and the handshake takes only two messages \
                  because you already hold the peer's public key.",
        gets: &[
            PEER_PROVEN_MSG2,
            YOU_PROVE_AFTER,
            "Data can go out in message 1, already encrypted to the peer's key.",
        ],
        cautions: &[
            "Until your first message after the handshake, the peer must not act on your \
             message-1 payload: it could be forged or replayed.",
            "If the peer's private key is ever stolen, anyone who recorded message 1 can read \
             its payload and your public key (no forward secrecy).",
            "What the peer sends until your first message after the handshake, message 2 \
             included, has only weak forward secrecy.",
        ],
        more: &[
            "Until your first message after the handshake proves your key, the peer cannot \
             tell your message-1 payload from a forgery or a replay.",
            "If an active attacker impersonates you in message 1 and later steals your private \
             key, it can read the peer's message 2 and anything the peer sends before your \
             first message after the handshake (weak forward secrecy).",
            WHICH_PEER_FULL,
        ],
        code: &[
            "`read_message_1_with` hands the peer's code your key, to accept or reject.",
            PEER_PENDING,
            "Your message-1 payload reaches the peer as `Claimed`, from a sender not yet \
             proven. The peer should act on it only once `vouch` on its confirmed `Transport` \
             releases it.",
        ],
        alternates: &[
            Alt {
                name: "pqXK",
                note: "your key goes out encrypted in message 3, after the peer has proven its \
                       own.",
            },
            Alt {
                name: "pqXX",
                note: "the peer's key arrives during the handshake, so nothing is arranged in \
                     advance.",
            },
        ],
        diag: None,
    },
    Info {
        name: "pqXK",
        summary: "Both sides are authenticated: you already hold the peer's public key, and \
                  you send your own only once the peer has proven its key.",
        gets: &[PEER_PROVEN_MSG2, YOU_PROVE_AFTER],
        cautions: &[REPLAY_MSG1, NO_FS_MSG1, PEER_MSG4_WEAK_FS_SHORT],
        more: &[PEER_MSG4_WEAK_FS, WHICH_PEER_FULL],
        code: &[
            "`read_message_3_with` hands the peer's code your key, to accept or reject.",
            PEER_PENDING,
            "Your message-3 payload reaches the peer as `Claimed`, from a sender not yet \
             proven. The peer should act on it only once `vouch` on its confirmed `Transport` \
             releases it.",
        ],
        alternates: &[],
        diag: None,
    },
    Info {
        name: "pqIX",
        summary: "Both sides are authenticated with nothing arranged in advance: each side's \
                  code checks the other's key, and yours is sent first, in message 1.",
        gets: &[
            "You prove your key with message 3, the last handshake message.",
            "The peer proves its key with its first message after the handshake.",
            PEER_KEY_MSG2,
        ],
        cautions: &[
            "Message 1 is not encrypted: anyone watching sees your public key and its payload.",
            "The peer's message 2, and what you send from message 3 until the peer proves its \
             key, have only weak forward secrecy.",
        ],
        more: &[PEER_MSG2_WEAK_FS, YOUR_MSG3_WEAK_FS],
        code: &[
            "`read_message_1_with` and `read_message_2_with` hand each side the other's key, \
             to accept or reject.",
            YOU_PENDING,
            "The payloads of message 1 (for the peer) and message 2 (for you) arrive as \
             `Claimed`, from a sender not yet proven. Act on each only after its sender is \
             proven, when `vouch` releases it.",
        ],
        alternates: &[],
        diag: None,
    },
];

pub fn fixture(name: &str) -> &'static Fixture {
    FIXTURES
        .iter()
        .find(|f| f.name == name)
        .expect("every wizard pattern has a fixture")
}

pub fn info(name: &str) -> &'static Info {
    INFO.iter()
        .find(|i| i.name == name)
        .expect("every wizard pattern has metadata")
}

/// The wizard's whole state space: three answers resolve to a PQNoise
/// pattern. "peer key known" only means something while the peer
/// authenticates at all (pre-knowing a key *is* how a 2-message pattern
/// authenticates it), so the wizard never asks it when `peer` is off — the
/// `_` arms mirror that.
pub fn pick(you: bool, peer: bool, known: bool) -> &'static str {
    match (you, peer, known) {
        (false, false, _) => "pqNN",
        (false, true, true) => "pqNK",
        (false, true, false) => "pqNX",
        (true, false, _) => "pqXN",
        (true, true, false) => "pqXX",
        (true, true, true) => "pqIK",
    }
}

/// The message sizes of a trace, e.g. "1184, 2304, 2320 and 1120".
pub fn sizes(f: &Fixture) -> String {
    let all: Vec<String> = f.msgs.iter().map(|m| m.size.to_string()).collect();
    match all.split_last() {
        Some((last, [])) => last.clone(),
        Some((last, rest)) => format!("{} and {last}", rest.join(", ")),
        None => String::new(),
    }
}

/// The pattern's cost, from the pinned trace: e.g. "Four messages · 6928
/// bytes of handshake, with empty payloads".
pub fn cost(f: &Fixture) -> String {
    let n = match f.msgs.len() {
        2 => "Two",
        3 => "Three",
        4 => "Four",
        _ => unreachable!("the wizard's patterns have two to four messages"),
    };
    let total: usize = f.msgs.iter().map(|m| m.size).sum();
    format!("{n} messages · {total} bytes of handshake, with empty payloads")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every answer, alternate and default the wizard can select resolves to
    /// both a fixture and its metadata — a miss would be a panic in the
    /// browser.
    #[test]
    fn every_reachable_pattern_resolves() {
        let mut names = vec!["pqXX"]; // the result card's initial selection
        for you in [false, true] {
            for peer in [false, true] {
                for known in [false, true] {
                    let rec = pick(you, peer, known);
                    names.push(rec);
                    names.extend(info(rec).alternates.iter().map(|a| a.name));
                }
            }
        }
        for n in names {
            assert_eq!(fixture(n).name, n);
            assert_eq!(info(n).name, n);
            assert!(
                n.starts_with("pq"),
                "{n}: the wizard offers PQNoise patterns only"
            );
            assert!(
                fixture(n).decl.contains("MlKem768"),
                "{n}: declared over ML-KEM"
            );
            // `cost` panics outside two to four messages, and the release
            // profile aborts on panic: call it for every reachable card.
            assert!(cost(fixture(n)).contains("messages"));
            let i = info(n);
            assert!(!i.summary.is_empty(), "{n}: a summary");
            assert!(
                (1..=3).contains(&i.gets.len()),
                "{n}: one to three \"what you get\" bullets"
            );
            assert!(
                (1..=3).contains(&i.cautions.len()),
                "{n}: one to three cautions shown"
            );
        }
        assert_eq!(FIXTURES.len(), INFO.len());
    }

    /// Every string a card shows: sentence case where it starts a block, no
    /// chained semicolons, and balanced code spans.
    #[test]
    fn card_text_follows_the_wording_rules() {
        for i in INFO {
            for t in blocks_of(i) {
                let first = t.chars().next().unwrap();
                assert!(
                    first.is_uppercase() || first == '`',
                    "{}: starts in sentence case: {t}",
                    i.name
                );
                assert!(t.ends_with('.'), "{}: a full sentence: {t}", i.name);
                assert_eq!(t.matches('`').count() % 2, 0, "{}: {t}", i.name);
            }
            let notes = i.alternates.iter().map(|a| a.note);
            for t in blocks_of(i).chain(notes) {
                assert!(!t.contains(';'), "{}: no semicolons: {t}", i.name);
            }
        }
    }

    /// Every variant of the lines every card ends with, shown or not: both
    /// sides of the release gate follow the wording rules.
    fn every_card_variants() -> impl Iterator<Item = &'static str> {
        use crate::copy::*;
        [
            EVERY_CARD_RNG_LINES,
            EVERY_CARD_PQ_LINES,
            EVERY_CARD_AUDIT_LINES,
        ]
        .into_iter()
        .flatten()
        .map(|l| l.text)
    }

    fn blocks_of(i: &Info) -> impl Iterator<Item = &'static str> + '_ {
        std::iter::once(i.summary)
            .chain(i.gets.iter().copied())
            .chain(i.cautions.iter().copied())
            .chain(i.more.iter().copied())
            .chain(i.code.iter().copied())
            .chain(every_card_variants())
    }

    fn words(t: &str) -> usize {
        t.split_whitespace()
            .filter(|w| w.chars().any(char::is_alphanumeric))
            .count()
    }

    /// The closed card's own prose: summary, cost, what you get and the
    /// cautions shown. On top come the same 19 words of headings and
    /// disclosure titles on every card, and, on an alternate, one "Compared
    /// with" line (at most 20 words). Set to the measured maximum rounded up
    /// to 5, never above 140.
    const CLOSED_CARD_CAP: usize = 135;

    /// Each reachable card, as it can be shown: closed, it stays under
    /// `CLOSED_CARD_CAP` words; every sentence behind a disclosure stays
    /// under 40 words; at most three tabs.
    #[test]
    fn card_budgets() {
        use crate::copy::{CARD_CAUTIONS, CARD_CODE, CARD_GETS, CARD_MORE};
        let headings = [CARD_GETS, CARD_CAUTIONS, CARD_MORE, CARD_CODE];
        assert_eq!(
            headings.map(words).iter().sum::<usize>(),
            19,
            "the card's fixed titles"
        );
        let mut worst = 0;
        for you in [false, true] {
            for peer in [false, true] {
                for known in [false, true] {
                    let rec = pick(you, peer, known);
                    let alts = info(rec).alternates;
                    assert!(
                        alts.len() <= 2,
                        "{rec}: at most three tabs, the recommendation's included"
                    );
                    let shown = std::iter::once((rec, None))
                        .chain(alts.iter().map(|a| (a.name, Some(a.note))));
                    for (n, note) in shown {
                        let i = info(n);
                        let cost = cost(fixture(n));
                        let context = note.map(|c| {
                            format!(
                                "{} {c}",
                                crate::copy::CARD_COMPARED.replace("{pattern}", rec)
                            )
                        });
                        assert!(
                            context.as_deref().map_or(0, words) <= 20,
                            "{n}: a short comparison"
                        );
                        let total = words(i.summary)
                            + words(&cost)
                            + i.gets.iter().map(|t| words(t)).sum::<usize>()
                            + i.cautions.iter().map(|t| words(t)).sum::<usize>();
                        worst = worst.max(total);
                        assert!(
                            total <= CLOSED_CARD_CAP,
                            "{n} after {rec}: {total} words closed"
                        );
                    }
                }
            }
        }
        const { assert!(CLOSED_CARD_CAP <= 140, "the cap is never raised above 140") };
        assert!(
            CLOSED_CARD_CAP - worst < 5,
            "CLOSED_CARD_CAP is the measured maximum ({worst}) rounded up to 5"
        );
        for i in INFO {
            for t in i
                .more
                .iter()
                .chain(i.code)
                .copied()
                .chain(every_card_variants())
            {
                for s in t.split_inclusive(". ") {
                    assert!(words(s) <= 40, "{}: a sentence over 40 words: {s}", i.name);
                }
            }
        }
    }

    /// The always-visible cautions stay short enough to read at a glance;
    /// the full sentences live behind the card's first disclosure.
    #[test]
    fn shown_cautions_are_short() {
        for i in INFO {
            for t in i.cautions {
                let words = t.split_whitespace().count();
                assert!(words <= 24, "{}: {words} words: {t}", i.name);
            }
        }
    }

    /// A card that shows a weak-forward-secrecy caution in short form also
    /// states, behind its disclosure, every attack that it names: one full
    /// sentence per row of docs/pqnoise.md's forward-secrecy table that the
    /// pattern fills (pqXX and pqIX have two, one per side).
    #[test]
    fn shortened_cautions_keep_their_full_sentence() {
        for i in INFO {
            let short = i
                .cautions
                .iter()
                .any(|t| t.contains("weak forward secrecy") && !t.contains("attacker"));
            let full = i
                .more
                .iter()
                .filter(|t| t.contains("active attacker") && t.contains("weak forward secrecy"))
                .count();
            let want = match i.name {
                "pqXX" | "pqIX" => 2,
                "pqNX" | "pqXN" | "pqIK" | "pqXK" => 1,
                _ => 0,
            };
            assert_eq!(
                full, want,
                "{}: full weak-forward-secrecy sentences",
                i.name
            );
            assert_eq!(short, want > 0, "{}: a short weak-FS caution shown", i.name);
        }
    }

    /// pqNK, pqIK and pqXK open message 1 with an `skem` ciphertext sent in
    /// the clear: each card says whether that hides the peer is unanalysed.
    #[test]
    fn which_peer_caution_on_clear_skem_patterns() {
        for n in ["pqNK", "pqIK", "pqXK"] {
            let i = info(n);
            assert!(
                i.cautions
                    .iter()
                    .chain(i.more)
                    .any(|t| t.contains("which peer you are contacting")
                        && t.contains("not been analysed")),
                "{n}: the identity-hiding caution"
            );
        }
    }

    #[test]
    fn the_diagnostic_is_noise_rule_4() {
        let d = info("pqNX").diag.as_ref().unwrap();
        assert!(d
            .text
            .starts_with("error: the responder's `s` (msg 2) is never the target of an `skem`"));
    }
}
