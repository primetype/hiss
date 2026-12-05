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

/// Per-pattern editorial metadata, rendered as the result card's groups
/// (hand-written; the *claims* here follow docs/pqnoise.md's pattern,
/// forward-secrecy and token tables, and `tests/claims.rs` checks the
/// pending side, the `Claimed` payloads, the `read_message_N_with` hooks and
/// which statics travel in the clear against the generated types; every
/// *number* rendered next to them comes from the pinned fixture).
///
/// In every string, "you" are the side opening the connection and "the
/// peer" the side answering. Text between backticks renders as code.
pub struct Info {
    pub name: &'static str,
    /// One plain sentence under the pattern's name: who ends up
    /// authenticated, and what must be arranged in advance.
    pub summary: &'static str,
    /// "What you get": positive facts only. The pattern's cost — messages
    /// and bytes — is added from the fixture.
    pub gets: &'static [&'static str],
    /// "Before you rely on it": the pattern's own cautions, one sentence
    /// each, in the reserved warning colour. The caveat every pattern shares
    /// sits once at the foot of the card instead.
    pub cautions: &'static [&'static str],
    /// "In your code": how hiss surfaces the pattern. Empty when there is
    /// nothing special, and then the group is omitted.
    pub code: &'static [&'static str],
    pub alternates: &'static [Alt],
    pub diag: Option<Diag>,
}

/// `noise!`'s rejection of pqNX cut after message 2 — validity rule 4. The
/// exact file hiss's `ui_pq` trybuild test pins.
const RULE4_DIAG: &str = include_str!("../../tests/ui_pq/rule4_unconfirmable_static.stderr");

const MSG1_CLEAR: &str =
    "Message 1 is not encrypted: put nothing in its payload that needs to stay secret.";
const REPLAY_MSG1: &str = "Your message-1 payload can be replayed: anyone who records message 1 \
     can send it to the peer again.";
const NO_FS_MSG1: &str = "If the peer's private key is ever stolen, anyone who recorded message \
     1 can read its payload (no forward secrecy).";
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
            "Encryption against a passive eavesdropper: someone who records the traffic but \
             does not tamper with it.",
            "No keys to ship, store or exchange beforehand.",
            "Both sides hold a ready channel as soon as the handshake ends.",
        ],
        cautions: &[
            "It authenticates no one, so it protects only against a passive eavesdropper: \
             an attacker who intercepts the connection can answer in the peer's place.",
            "Use it only with authentication added on top, or pick pqXX (the next tab), \
             which also needs nothing arranged in advance.",
            MSG1_CLEAR,
        ],
        code: &[],
        alternates: &[Alt {
            name: "pqXX",
            note: "both sides are authenticated, still with nothing arranged in advance. Four \
                   messages.",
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
            "Both sides hold a ready channel as soon as the handshake ends: neither waits for \
             proof.",
            "Data can go out in message 1, already encrypted to the peer's key.",
        ],
        cautions: &[
            REPLAY_MSG1,
            NO_FS_MSG1,
            "It has not been analysed whether message 1 hides which peer you are contacting: \
             the peer's key itself is not sent, but a ciphertext made for that key is sent in \
             the clear.",
        ],
        code: &[],
        alternates: &[
            Alt {
                name: "pqNX",
                note: "the peer's key arrives during the handshake instead. Three messages, \
                       and the peer proves its key only after the handshake.",
            },
            Alt {
                name: "pqXX",
                note: "you are authenticated too. Four messages.",
            },
        ],
        diag: None,
    },
    Info {
        name: "pqNX",
        summary: "The peer is authenticated by a public key it sends during the handshake for \
             your code to check, and you stay anonymous.",
        gets: &[
            "The peer is authenticated without you holding its key beforehand.",
            "The peer proves its key with its first message after the handshake.",
            PEER_KEY_MSG2,
            SELF_ANON,
        ],
        cautions: &[
            "Nothing checks the peer's key for you: your code must compare it with something \
             you trust.",
            YOUR_MSG3_WEAK_FS,
            MSG1_CLEAR,
        ],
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
                note: "ship the peer's key in advance instead. Two messages, and the peer is \
                       proven during the handshake.",
            },
            Alt {
                name: "pqXX",
                note: "you are authenticated too. Four messages.",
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
            "The peer receives your public key and can accept or reject it.",
            YOU_PROVE_AFTER,
            "Your public key travels encrypted in message 3, hidden from anyone who only \
             watches the traffic.",
            "No keys to ship or exchange beforehand.",
        ],
        cautions: &[
            "The peer is never authenticated: be sure that is really what you want.",
            "Whoever answers learns your public key, because the peer is never authenticated.",
            PEER_MSG4_WEAK_FS,
            MSG1_CLEAR,
        ],
        code: &[
            "`read_message_3_with` hands the peer's code your key, to accept or reject.",
            PEER_PENDING,
            "Your message-3 payload reaches the peer as `Claimed`, from a sender not yet \
             proven. The peer should act on it only once `vouch` on its confirmed `Transport` \
             releases it.",
        ],
        alternates: &[Alt {
            name: "pqXX",
            note: "the peer is authenticated too, which is almost always what you want. Four \
                 messages, like pqXN.",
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
            "Your public key goes out in message 3, before the peer has proven its own: if \
             your code accepted an impostor's key in message 2, the impostor learns yours.",
            "If an active attacker impersonates the peer in message 2 and later steals the \
             peer's private key, it can read your message 3, your public key included (weak \
             forward secrecy).",
            PEER_MSG4_WEAK_FS,
            MSG1_CLEAR,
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
                note: "three messages instead of four, but your public key is sent in the \
                       clear, and the peer proves its key only after the handshake.",
            },
            Alt {
                name: "pqIK",
                note: "two messages, if you can ship the peer's key in advance.",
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
            "Until your first message after the handshake proves your key, the peer cannot \
             tell your message-1 payload from a forgery or a replay, so it must not act on it.",
            "If the peer's private key is ever stolen, anyone who recorded message 1 can read \
             both its payload and your public key (no forward secrecy).",
            "If an active attacker impersonates you in message 1 and later steals your private \
             key, it can read the peer's message 2 and anything the peer sends before your \
             first message after the handshake (weak forward secrecy).",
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
                note: "your key goes out in message 3, after the peer has proven its own. \
                       Four messages.",
            },
            Alt {
                name: "pqXX",
                note: "the peer's key arrives during the handshake, so nothing is arranged in \
                     advance. Four messages.",
            },
        ],
        diag: None,
    },
    Info {
        name: "pqXK",
        summary: "Both sides are authenticated: you already hold the peer's public key, and \
                  you send your own only once the peer has proven its key.",
        gets: &[
            PEER_PROVEN_MSG2,
            "Your public key travels encrypted in message 3, after the peer has proven its \
             own.",
            YOU_PROVE_AFTER,
        ],
        cautions: &[REPLAY_MSG1, NO_FS_MSG1, PEER_MSG4_WEAK_FS],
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
        summary: "Both sides are authenticated with nothing arranged in advance, and you send \
                  your public key first, in message 1.",
        gets: &[
            "You prove your key with message 3, the last handshake message.",
            "The peer proves its key with its first message after the handshake.",
            PEER_KEY_MSG2,
        ],
        cautions: &[
            "Your public key is sent in the clear, in message 1: anyone watching sees it.",
            MSG1_CLEAR,
            PEER_MSG2_WEAK_FS,
            YOUR_MSG3_WEAK_FS,
        ],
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
                (1..=4).contains(&i.gets.len()),
                "{n}: one to four \"what you get\" bullets"
            );
            assert!(
                (1..=4).contains(&i.cautions.len()),
                "{n}: one to four cautions"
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

    fn blocks_of(i: &Info) -> impl Iterator<Item = &'static str> + '_ {
        std::iter::once(i.summary)
            .chain(i.gets.iter().copied())
            .chain(i.cautions.iter().copied())
            .chain(i.code.iter().copied())
    }

    #[test]
    fn the_diagnostic_is_noise_rule_4() {
        let d = info("pqNX").diag.as_ref().unwrap();
        assert!(d
            .text
            .starts_with("error: the responder's `s` (msg 2) is never the target of an `skem`"));
    }
}
