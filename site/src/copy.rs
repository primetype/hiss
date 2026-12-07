//! Every sentence the page shows, as data, with where it comes from.
//!
//! No leptos import: `tests/page.rs` includes this file with `#[path]`,
//! checks every line against the repository (sources, quotes, budgets, the
//! release gate) and renders `llms.txt` from it.
//!
//! Text markup, parsed by the page and by the tests alike: `[label](url)` is
//! a link and `` `x` `` is code. In a URL, `{T}` is the repository at the
//! release tag shown (`blob/v{V}/`), `{A}` hiss-apple's own release tag,
//! `{C}` the commit the page was built from (for `site/` paths only) and
//! `{V}` the hiss version.
//!
//! **The release gate.** A line carries a [`Shown`]. The page reads only the
//! resolved `pub const` of each slot (a `&str`, or an `Option<&str>` for a
//! gated slot), never the slot's array, so a variant that is not shown is
//! never compiled into the WASM. `tests/page.rs` checks that, and that no
//! name the CHANGELOG lists only as unreleased reaches the page.
#![allow(dead_code)]

/// The hiss release the page was built with: the root `Cargo.toml`'s
/// `[package] version`, read by `build.rs`.
pub const HISS_VERSION: &str = env!("HISS_VERSION");
/// hiss-apple's `[package] version`, read by `build.rs`.
pub const HISS_APPLE_VERSION: &str = env!("HISS_APPLE_VERSION");
/// Whether that hiss-apple release admits `HISS_VERSION`, per the "Requires
/// `hiss` …" line of its CHANGELOG section (`build.rs`).
pub const HISS_APPLE_ADMITS: bool = matches!(env!("HISS_APPLE_ADMITS").as_bytes(), b"1");
/// The commit the page was built from (`GITHUB_SHA`), or the release tag.
pub const SITE_COMMIT: &str = env!("SITE_COMMIT");

pub const REPO: &str = "https://github.com/primetype/hiss";

/// When a line is rendered.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Shown {
    Always,
    /// Rendered only when `HISS_VERSION` > v. `v` is the LAST RELEASED
    /// version when the line was written (a `## [v]` CHANGELOG heading),
    /// never a guess at the next one: 0.5.3 and 0.6.0 both open it.
    After(&'static str),
    /// Rendered only while `HISS_VERSION` <= v: the released wording that an
    /// `After(v)` line in the same slot replaces at the same commit.
    Until(&'static str),
    /// Rendered only while a released hiss-apple admits `HISS_VERSION`.
    WithApple,
    WithoutApple,
}

/// Where a line sits, which decides the budget it counts against.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Zone {
    /// The nav and the hero: the first screen.
    FirstScreen,
    /// In view with every disclosure and the wizard closed.
    InView,
    /// Behind a `<details>` on the page.
    Disclosure,
    /// In the wizard (questions and the result card).
    Card,
    /// Only in `llms.txt`.
    LlmsOnly,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Tone {
    Plain,
    /// Warn orange: a security caveat, and nothing else.
    Warn,
}

#[derive(Clone, Copy, Debug)]
pub struct Line {
    /// `section.name`: the section prefix groups the budgets.
    pub id: &'static str,
    pub text: &'static str,
    pub shown: Shown,
    /// Public names it mentions (`SharedKem`, `Hedged`, `ML-DSA`…).
    pub names: &'static [&'static str],
    /// `(file, fragment)`: the fragment (the whole text, link markup and
    /// backticks stripped, when empty) is, squashed, a substring of the file.
    pub quote: &'static [(&'static str, &'static str)],
    /// Space-separated `file#anchor` it rests on (the anchor is a heading
    /// slug of a Markdown file; other files are cited whole).
    pub source: &'static str,
    pub zone: Zone,
    pub tone: Tone,
}

const fn l(id: &'static str, text: &'static str, source: &'static str) -> Line {
    Line {
        id,
        text,
        shown: Shown::Always,
        names: &[],
        quote: &[],
        source,
        zone: Zone::InView,
        tone: Tone::Plain,
    }
}

impl Line {
    const fn zone(mut self, z: Zone) -> Self {
        self.zone = z;
        self
    }
    const fn warn(mut self) -> Self {
        self.tone = Tone::Warn;
        self
    }
    const fn quote(mut self, q: &'static [(&'static str, &'static str)]) -> Self {
        self.quote = q;
        self
    }
    const fn shown(mut self, s: Shown) -> Self {
        self.shown = s;
        self
    }
}

const fn parse(v: &str) -> [u64; 3] {
    let b = v.as_bytes();
    let mut out = [0u64; 3];
    let (mut i, mut k) = (0, 0);
    while i < b.len() {
        let c = b[i];
        if c == b'.' {
            k += 1;
            assert!(k < 3, "a version is x.y.z");
        } else {
            assert!(c.is_ascii_digit(), "a version is x.y.z");
            out[k] = out[k] * 10 + (c - b'0') as u64;
        }
        i += 1;
    }
    assert!(k == 2, "a version is x.y.z");
    out
}

/// `a > b`, for x.y.z versions.
pub const fn newer(a: &str, b: &str) -> bool {
    let (x, y) = (parse(a), parse(b));
    let mut i = 0;
    while i < 3 {
        if x[i] != y[i] {
            return x[i] > y[i];
        }
        i += 1;
    }
    false
}

pub const fn shown_at(v: &str, apple: bool, s: Shown) -> bool {
    match s {
        Shown::Always => true,
        Shown::After(w) => newer(v, w),
        Shown::Until(w) => !newer(v, w),
        Shown::WithApple => apple,
        Shown::WithoutApple => !apple,
    }
}

/// The one text of a slot shown at `(v, apple)`; `None` if no variant is.
/// Two variants shown at once is a compile error.
pub const fn resolve_at(v: &str, apple: bool, slot: &[Line]) -> Option<&'static str> {
    let mut found = None;
    let mut i = 0;
    while i < slot.len() {
        if shown_at(v, apple, slot[i].shown) {
            assert!(found.is_none(), "two variants of a slot are shown at once");
            found = Some(slot[i].text);
        }
        i += 1;
    }
    found
}

const fn now(slot: &[Line]) -> Option<&'static str> {
    resolve_at(HISS_VERSION, HISS_APPLE_ADMITS, slot)
}

/// A slot that is always shown: its text, or a compile error.
const fn must(slot: &[Line]) -> &'static str {
    match now(slot) {
        Some(t) => t,
        None => panic!("an always-shown slot has nothing shown"),
    }
}

/// Declares slots: `NAME = [lines…];` makes `NAME_LINES` (the variants, for
/// the tests) and `NAME` (the resolved text, the only thing the page reads).
/// `fixed` slots always show one line (`&str`); `gated` ones may show none
/// (`Option<&str>`).
macro_rules! slots {
    ($( $(#[$m:meta])* $kind:ident $name:ident $lines:ident = [ $($l:expr),* $(,)? ]; )*) => {
        $(
            $(#[$m])*
            pub const $lines: &[Line] = &[$($l),*];
            slots!(@one $kind $name $lines);
        )*
        /// Every slot, for the tests.
        pub const SLOTS: &[&[Line]] = &[$($lines),*];
        /// Every slot by the name `app.rs` reads it under (`c::NAME`), for
        /// the tests that check what app.rs passes where.
        pub const SLOT_NAMES: &[(&str, &[Line])] = &[$((stringify!($name), $lines)),*];
    };
    (@one fixed $name:ident $lines:ident) => { pub const $name: &str = must($lines); };
    (@one gated $name:ident $lines:ident) => { pub const $name: Option<&str> = now($lines); };
}

use Zone::{Card, Disclosure, FirstScreen, LlmsOnly};

slots! {
    // ── Nav ──────────────────────────────────────────────────────────────
    fixed NAV_MARK NAV_MARK_LINES = [l("nav.mark", "hiss", "Cargo.toml").zone(FirstScreen)];
    fixed NAV_DOCS NAV_DOCS_LINES = [
        l("nav.docs", "[docs.rs ↗](https://docs.rs/hiss/{V})", "Cargo.toml").zone(FirstScreen),
    ];
    fixed NAV_GITHUB NAV_GITHUB_LINES = [
        l("nav.github", "[github ↗](https://github.com/primetype/hiss)", "Cargo.toml")
            .zone(FirstScreen),
    ];

    // ── Hero ─────────────────────────────────────────────────────────────
    /// The README's tagline up to its dash (`headline_is_the_readme_tagline`).
    fixed HERO_H1 HERO_H1_LINES = [
        l("hero.h1", "Encrypted, authenticated channels between two peers you control.",
          "README.md#hiss").zone(FirstScreen),
    ];
    /// Also the meta and og descriptions (`head_matches_the_hero`).
    fixed HERO_SUB HERO_SUB_LINES = [
        l("hero.sub", "A Rust crate built on [Noise](https://noiseprotocol.org/): post-quantum \
           key agreement over ML-KEM, and a handshake checked by the compiler.",
          "README.md#hiss README.md#minimum-supported-rust-version")
            .zone(FirstScreen)
            .quote(&[("README.md", "post-quantum key agreement over ML-KEM, and a handshake checked by the compiler.")]),
    ];
    /// The page's one pill.
    fixed HERO_PILL HERO_PILL_LINES = [
        l("hero.pill", "unaudited · pre-1.0", "README.md#security SECURITY.md#security-policy")
            .zone(FirstScreen).warn(),
    ];
    fixed HERO_CTA HERO_CTA_LINES = [l("hero.cta", "[Quickstart →](#start)", "README.md#quickstart").zone(FirstScreen)];
    fixed HERO_WHY HERO_WHY_LINES = [l("hero.why", "[why hiss ↓](#pq)", "README.md#hiss").zone(FirstScreen)];
    fixed HERO_CAPTION HERO_CAPTION_LINES = [
        l("hero.caption", "The Quickstart's handshake. Wrong order or a skipped message will \
           not compile.", "README.md#quickstart src/lib.rs").zone(FirstScreen),
    ];

    // ── Section 1: why post-quantum ──────────────────────────────────────
    fixed S1_H2 S1_H2_LINES = [l("s1.h2", "Why post-quantum", "README.md#hiss")];
    /// The quoted span is checked against the README (`quoted_lines_are_the_docs`).
    fixed S1_QUOTE S1_QUOTE_LINES = [
        l("s1.quote", "[NIST](https://www.nist.gov/pqc/nist-statement-implications-recent-research-cryptographic-security), \
           3 December 2026: “organizations should aggressively accelerate their planned \
           transition to post quantum cryptography (PQC)”.", "README.md#hiss")
            .quote(&[("README.md", "organizations should aggressively accelerate their planned transition to post quantum cryptography (PQC)")]),
    ];
    fixed S1_ANSWER S1_ANSWER_LINES = [
        l("s1.answer", "hiss speaks PQNoise: key agreement by ML-KEM (FIPS 203) instead of \
           Diffie–Hellman.", "README.md#hiss")
            .quote(&[("README.md", "key agreement by ML-KEM (FIPS 203) instead of Diffie–Hellman")]),
    ];
    /// The agreed caveat, verbatim from SECURITY.md (also on every card).
    fixed S1_WARN S1_WARN_LINES = [
        l("s1.warn", "Pure ML-KEM, no hybrid mode: security rests on ML-KEM alone. PQNoise is \
           a published design (ACM CCS 2022), not yet a standard.",
          "README.md#pqnoise SECURITY.md#security-policy")
            .warn()
            .quote(&[
                ("README.md", "security rests on ML-KEM alone"),
                ("SECURITY.md", "PQNoise is a published design (ACM CCS 2022), not yet a standard"),
            ]),
    ];

    // ── Section 2: mistakes caught early ─────────────────────────────────
    fixed S2_H2 S2_H2_LINES = [
        l("s2.h2", "Mistakes caught before your code runs", "README.md#when-you-get-it-wrong")
            .quote(&[("README.md", "before your code runs")]),
    ];
    fixed S2_ANSWER S2_ANSWER_LINES = [
        l("s2.answer", "Each message is its own method, so a call out of order or a skipped \
           message will not compile. Nor will a pattern that breaks Noise's validity rules or \
           the PQNoise rules hiss adds.",
          "README.md#when-you-get-it-wrong docs/pqnoise.md#validity-rules")
            .quote(&[("README.md", "message is its own method")]),
    ];
    fixed S2_DIAG_SUMMARY S2_DIAG_SUMMARY_LINES = [
        l("s2.diag", "what the compiler says", "docs/pqnoise.md#validity-rules"),
    ];

    // ── Section 3: who is proven, and when ───────────────────────────────
    fixed S3_H2 S3_H2_LINES = [l("s3.h2", "Who is proven, and when", "README.md#which-pattern")];
    fixed S3_ANSWER S3_ANSWER_LINES = [
        l("s3.answer", "With post-quantum keys, one side often finishes the handshake before \
           its peer is proven. That side can send, but not read, until the peer's next message \
           proves the peer's key.", "README.md#pqnoise"),
    ];
    fixed S3_WARN S3_WARN_LINES = [
        l("s3.warn", "Proven is not trusted. Leave the check out and you have an encrypted \
           channel to a stranger.", "README.md#which-pattern README.md#quickstart")
            .warn()
            .quote(&[("README.md", "Leave the check out and you have an encrypted channel to a stranger.")]),
    ];
    fixed S3_BUTTON S3_BUTTON_LINES = [l("s3.button", "find your handshake →", "README.md#which-pattern")];
    fixed S3_CAPTION S3_CAPTION_LINES = [
        l("s3.caption", "Three questions pick the pattern. Not sure? pqXX.", "README.md#which-pattern"),
    ];
    fixed S3_CASES_SUMMARY S3_CASES_SUMMARY_LINES = [l("s3.cases", "common cases", "README.md#which-pattern")];

    // ── Section 4: your sockets, your runtime, your keys ─────────────────
    fixed S4_H2 S4_H2_LINES = [l("s4.h2", "Your sockets, your runtime, your keys", "README.md#providers")];
    fixed S4_IO S4_IO_LINES = [
        l("s4.io", "hiss does no I/O and needs no async runtime: each call hands you bytes, \
           and each handshake message has a fixed size.",
          "README.md#quickstart README.md#platforms"),
    ];
    fixed S4_KEYS S4_KEYS_LINES = [
        l("s4.keys", "Every key operation goes through a provider, so a static key can stay in \
           hardware: [hiss-apple]({A}README.md) for the Secure Enclave, or your own HSM.",
          "README.md#providers README.md#bring-your-own hiss-apple/README.md#what-it-is")
            .shown(Shown::WithApple),
        l("s4.keys", "Every key operation goes through a provider, so a static key can stay in \
           hardware, such as your own HSM.", "README.md#providers README.md#bring-your-own")
            .shown(Shown::WithoutApple),
    ];
    fixed S4_CUSTODY_SUMMARY S4_CUSTODY_SUMMARY_LINES = [l("s4.custody", "custody, in detail", "README.md#providers")];
    gated CUSTODY_APPLE CUSTODY_APPLE_LINES = [
        l("s4.custody.apple", "On macOS and iOS 26 or later, hiss-apple keeps a party's static key \
           in the Secure Enclave. Without one, static keys fall back to hiss's software ML-KEM.",
          "hiss-apple/README.md#what-it-is").zone(Disclosure).shown(Shown::WithApple)
            .quote(&[("hiss-apple/README.md", "keeps a party's static key in the Secure Enclave"),
                     ("hiss-apple/README.md", "static keys fall back to hiss's software ML-KEM")]),
    ];
    fixed CUSTODY_MEMORY CUSTODY_MEMORY_LINES = [
        l("s4.custody.memory", "The shared secret, the session keys, the ephemeral keys and the \
           plaintext are in process memory, as with software custody.",
          "hiss-apple/README.md#what-enclave-custody-does-and-does-not-protect")
            .zone(Disclosure).quote(&[("hiss-apple/README.md", "")]),
    ];
    gated CUSTODY_NO_ATTESTATION CUSTODY_NO_ATTESTATION_LINES = [
        l("s4.custody.attest", "Enclave custody adds no post-quantum strength and gives peers \
           no attestation.", "hiss-apple/README.md#what-enclave-custody-does-and-does-not-protect")
            .zone(Disclosure).shown(Shown::WithApple).quote(&[("hiss-apple/README.md", "")]),
    ];
    gated CUSTODY_CI CUSTODY_CI_LINES = [
        l("s4.custody.ci", "No Secure Enclave path of hiss-apple is exercised in CI: its enclave \
           tests run on a Mac before each hiss-apple release.", "SECURITY.md#pqnoise-handshakes")
            .zone(Disclosure).shown(Shown::WithApple),
    ];
    gated CUSTODY_EXPOSED CUSTODY_EXPOSED_LINES = [
        l("s4.custody.exposed", "Exposed server with an enclave key? Prefer pqXX: every pqIK \
           message 1 costs a static-key decapsulation before anything about the initiator is \
           proven.",
          "hiss-apple/README.md#operational-advice README.md#which-pattern")
            .zone(Disclosure).shown(Shown::WithApple)
            .quote(&[("README.md", "before anything about the initiator is proven")]),
    ];
    fixed CUSTODY_OWN CUSTODY_OWN_LINES = [
        l("s4.custody.own", "Your own backend implements `CryptoKeyProvider` and `KemProvider`. \
           [providers ↗]({T}README.md#bring-your-own)", "README.md#bring-your-own")
            .zone(Disclosure),
    ];
    /// Empty until the README's "Reusing a static key" names `SharedKem`:
    /// then an `After("<last release>")` line quoting it.
    gated CUSTODY_SHARED_KEM CUSTODY_SHARED_KEM_LINES = [];
    /// Empty until the README says ML-DSA signing is software and hiss-apple
    /// holds ML-KEM keys only: then an `After("<last release>")` quote.
    gated CUSTODY_NO_SIGNER CUSTODY_NO_SIGNER_LINES = [];

    // ── Section 5: which suite ───────────────────────────────────────────
    fixed SUITE_H2 SUITE_H2_LINES = [l("suite.h2", "Which suite", "README.md#supported-suite")];
    fixed SUITE_LEAD SUITE_LEAD_LINES = [
        l("suite.lead", "There is no default suite: every declaration names all three. Start from \
           the Quickstart's ([why ↗]({T}README.md#supported-suite)).",
          "README.md#supported-suite src/lib.rs"),
    ];
    // The rows: label, then text. `suite_rows_match_readme` requires them to
    // be the README's `<!-- site:suite -->` block, in order.
    fixed SUITE_KEM_LABEL SUITE_KEM_LABEL_LINES = [l("suite.kem.label", "key agreement", "README.md#supported-suite")];
    /// Its `After` variant, with the ML-DSA change, follows the README's KEM rule.
    fixed SUITE_KEM SUITE_KEM_LINES = [
        l("suite.kem", "`MlKem768`, the Quickstart's, with smaller messages. `MlKem1024` is the larger parameter set.",
          "README.md#supported-suite"),
    ];
    fixed SUITE_CIPHER_LABEL SUITE_CIPHER_LABEL_LINES = [l("suite.cipher.label", "cipher", "README.md#supported-suite")];
    fixed SUITE_CIPHER SUITE_CIPHER_LINES = [
        l("suite.cipher", "`ChaChaPoly`. `AesGcm` when a peer requires it or you have measured.",
          "README.md#supported-suite"),
    ];
    fixed SUITE_HASH_LABEL SUITE_HASH_LABEL_LINES = [l("suite.hash.label", "hash", "README.md#supported-suite")];
    fixed SUITE_HASH SUITE_HASH_LINES = [l("suite.hash", "`Blake2b`.", "README.md#supported-suite")];
    fixed SUITE_RNG_LABEL SUITE_RNG_LABEL_LINES = [l("suite.rng.label", "randomness", "README.md#supported-suite")];
    fixed SUITE_RNG SUITE_RNG_LINES = [
        l("suite.rng", "A CSPRNG you choose: `hiss` never picks one.",
          "README.md#supported-suite SECURITY.md#randomness-requirements"),
    ];
    fixed SUITE_CLASSICAL_LABEL SUITE_CLASSICAL_LABEL_LINES = [l("suite.classical.label", "classical", "README.md#supported-suite")];
    fixed SUITE_CLASSICAL SUITE_CLASSICAL_LINES = [
        l("suite.classical", "[A classical suite]({T}README.md#classical-patterns--for-peers-that-speak-classical-noise), \
           for peers that speak classical Noise.",
          "README.md#supported-suite README.md#classical-patterns--for-peers-that-speak-classical-noise"),
    ];
    /// Empty until the README's § Signatures lands with ML-DSA: then an
    /// `After("<last release>")` line under the table, saying the handshake
    /// never signs.
    gated SUITE_SIGNATURES SUITE_SIGNATURES_LINES = [];

    // ── Start ────────────────────────────────────────────────────────────
    fixed START_H2 START_H2_LINES = [l("start.h2", "Start", "README.md#quickstart")];
    fixed START_1 START_1_LINES = [
        l("start.1", "Add hiss and a random-number generator:", "README.md#quickstart"),
    ];
    fixed START_2 START_2_LINES = [
        l("start.2", "Follow the [Quickstart]({T}README.md#quickstart): four steps, where each \
           runs as a doctest.", "README.md#quickstart")
            .quote(&[("README.md", "where each runs as a doctest")]),
    ];
    fixed START_3 START_3_LINES = [
        l("start.3", "Keep its two checks: reject a key you do not expect, and drop the \
           session if `confirm` fails.", "README.md#quickstart"),
    ];
    fixed START_EXCERPT_SUMMARY START_EXCERPT_SUMMARY_LINES = [
        l("start.excerpt", "the Quickstart, in short", "README.md#quickstart"),
    ];
    fixed START_EXCERPT_CAPTION START_EXCERPT_CAPTION_LINES = [
        l("start.excerpt.caption", "An excerpt of [examples/quickstart.rs]({T}examples/quickstart.rs), \
           not runnable on its own.", "README.md#quickstart").zone(Disclosure),
    ];
    fixed START_LINK_PATTERN START_LINK_PATTERN_LINES = [
        l("start.link.pattern", "[which pattern? ↗]({T}README.md#which-pattern)", "README.md#which-pattern"),
    ];
    fixed START_LINK_SECURITY START_LINK_SECURITY_LINES = [
        l("start.link.security", "[security ↗]({T}SECURITY.md)", "SECURITY.md"),
    ];

    // ── Limits ───────────────────────────────────────────────────────────
    fixed LIMITS_SUMMARY LIMITS_SUMMARY_LINES = [l("limits.summary", "Before you rely on it", "README.md#security")];
    fixed LIMIT_AUDIT LIMIT_AUDIT_LINES = [
        l("limits.1", "Unaudited and pre-1.0: do not use it to protect anything you cannot \
           afford to lose.", "README.md#security")
            .zone(Disclosure).quote(&[("README.md", "to protect anything you cannot afford to lose.")]),
    ];
    fixed LIMIT_HYBRID LIMIT_HYBRID_LINES = [
        l("limits.2", "Pure ML-KEM, no hybrid mode: security rests on ML-KEM alone.", "README.md#pqnoise")
            .zone(Disclosure).quote(&[("README.md", "security rests on ML-KEM alone.")]),
    ];
    fixed LIMIT_STANDARD LIMIT_STANDARD_LINES = [
        l("limits.3", "PQNoise has no standard and no standards-body test vectors. Its bytes \
           agree with one implementation, clatter 2.3.0, which is not conformance. pqN, which \
           clatter lacks, is held only by a lock of hiss's own output.",
          "docs/pqnoise.md#what-is-unstandardised-or-unproven README.md#how-this-is-tested")
            .zone(Disclosure)
            .quote(&[
                ("README.md", "implementation, clatter 2.3.0"),
                ("README.md", "pqN, which clatter lacks, is held only by a lock of hiss's own output."),
            ]),
    ];
    fixed LIMIT_PROOF LIMIT_PROOF_LINES = [
        l("limits.4", "pqIKpsk1 and the own-freshness rule hiss applies to KEM patterns have no \
           security proof. Identity hiding is not analysed.",
          "docs/pqnoise.md#what-is-unstandardised-or-unproven README.md#pqnoise")
            .zone(Disclosure).quote(&[("README.md", "Identity hiding is not analysed.")]),
    ];
    /// Its `After` variant, with the hardening change, quotes the README's
    /// rewritten randomness sentences (and this line becomes its `Until`).
    fixed LIMIT_RNG LIMIT_RNG_LINES = [
        l("limits.5", "A predictable random-number generator on either side costs \
           authentication as well as confidentiality.",
          "README.md#pqnoise SECURITY.md#pqnoise-handshakes docs/pqnoise.md#what-is-unstandardised-or-unproven")
            .zone(Disclosure)
            .quote(&[("README.md", "on either side costs authentication as well as confidentiality.")]),
    ];
    fixed LIMIT_REPLAY LIMIT_REPLAY_LINES = [
        l("limits.6", "No message-1 payload is replay-protected when read, in any pattern.",
          "SECURITY.md#pqnoise-handshakes")
            .zone(Disclosure)
            .quote(&[("SECURITY.md", "No message-1 payload is replay-protected when read, in any pattern")]),
    ];
    fixed LIMIT_DATAGRAM LIMIT_DATAGRAM_LINES = [
        l("limits.7", "In datagram mode, your application must track the counters it has \
           accepted.", "SECURITY.md#out-of-scope")
            .zone(Disclosure).quote(&[("SECURITY.md", "must track the counters it has accepted")]),
    ];
    /// `{pqXX}` is formatted from the pqXX fixture's message sizes.
    fixed LIMIT_SIZES LIMIT_SIZES_LINES = [
        l("limits.8", "Handshake messages are large: pqXX sends {pqXX} bytes over ML-KEM-768.",
          "README.md#hiss README.md#pqnoise").zone(Disclosure),
    ];
    fixed LIMIT_SURFACE LIMIT_SURFACE_LINES = [
        l("limits.9", "Not covered: Noise's deferred patterns, PSK placements other than Kpsk0, \
           IKpsk1 and pqIKpsk1, and the fallback modifier.",
          "README.md#supported-suite SECURITY.md#known-limitations-and-non-goals").zone(Disclosure),
    ];
    fixed LIMIT_MORE LIMIT_MORE_LINES = [
        l("limits.10", "Everything else, backend by backend and pattern by pattern: \
           [SECURITY.md ↗]({T}SECURITY.md)", "SECURITY.md").zone(Disclosure),
    ];

    // ── Footer ───────────────────────────────────────────────────────────
    fixed FOOT_CRATE FOOT_CRATE_LINES = [
        l("foot.crate", "[hiss {V} on crates.io](https://crates.io/crates/hiss/{V})", "Cargo.toml"),
    ];
    fixed FOOT_TESTED FOOT_TESTED_LINES = [
        l("foot.tested", "[how it is tested]({T}README.md#how-this-is-tested)", "README.md#how-this-is-tested"),
    ];
    fixed FOOT_REPORT FOOT_REPORT_LINES = [
        l("foot.report", "[report a vulnerability privately]({T}SECURITY.md#reporting-a-vulnerability)",
          "SECURITY.md#reporting-a-vulnerability"),
    ];
    fixed FOOT_PLAIN FOOT_PLAIN_LINES = [l("foot.plain", "[plain text](llms.txt)", "site/README.md")];
    fixed FOOT_LICENSE FOOT_LICENSE_LINES = [l("foot.license", "MIT OR Apache-2.0", "Cargo.toml")];

    // ── The wizard: questions ────────────────────────────────────────────
    fixed WIZ_TITLE WIZ_TITLE_LINES = [l("wiz.title", "Find your handshake", "README.md#which-pattern").zone(Card)];
    fixed Q1_H2 Q1_H2_LINES = [l("wiz.q1", "Do you need to prove who you are?", "README.md#which-pattern").zone(Card)];
    fixed Q1_TEXT Q1_TEXT_LINES = [
        l("wiz.q1.text", "You open the connection. If yes, your long-term public key is part of \
           the handshake.", "README.md#which-pattern").zone(Card),
    ];
    fixed Q1_YES Q1_YES_LINES = [l("wiz.q1.yes", "Yes, the peer must verify me", "README.md#which-pattern").zone(Card)];
    fixed Q1_YES_HINT Q1_YES_HINT_LINES = [l("wiz.q1.yes.hint", "Enrolled devices, paired peers.", "README.md#which-pattern").zone(Card)];
    fixed Q1_NO Q1_NO_LINES = [l("wiz.q1.no", "No, I can stay anonymous", "README.md#which-pattern").zone(Card)];
    fixed Q1_NO_HINT Q1_NO_HINT_LINES = [
        l("wiz.q1.no.hint", "Like a browser and a public server.", "README.md#which-pattern").zone(Card),
    ];
    fixed Q2_H2 Q2_H2_LINES = [
        l("wiz.q2", "Does the peer need to prove who they are?", "README.md#which-pattern").zone(Card),
    ];
    fixed Q2_TEXT Q2_TEXT_LINES = [
        l("wiz.q2.text", "The peer answers. If yes, it proves its long-term key, and your code \
           decides whether to trust it.", "README.md#which-pattern README.md#quickstart").zone(Card),
    ];
    fixed Q2_YES Q2_YES_LINES = [
        l("wiz.q2.yes", "Yes, I must know who I'm talking to", "README.md#which-pattern").zone(Card),
    ];
    fixed Q2_YES_HINT Q2_YES_HINT_LINES = [l("wiz.q2.yes.hint", "Almost always what you want.", "README.md#which-pattern").zone(Card)];
    fixed Q2_NO Q2_NO_LINES = [l("wiz.q2.no", "No, any peer will do", "README.md#which-pattern").zone(Card)];
    fixed Q2_NO_HINT Q2_NO_HINT_LINES = [
        l("wiz.q2.no.hint", "Only sound with authentication added on top.", "README.md#which-pattern")
            .zone(Card),
    ];
    fixed Q3_H2 Q3_H2_LINES = [
        l("wiz.q3", "Do you already hold the peer's public key?", "README.md#which-pattern").zone(Card),
    ];
    fixed Q3_TEXT Q3_TEXT_LINES = [
        l("wiz.q3.text", "For example, shipped with your app or exchanged at enrolment.",
          "README.md#quickstart").zone(Card),
    ];
    fixed Q3_YES Q3_YES_LINES = [l("wiz.q3.yes", "Yes, I have it in advance", "README.md#which-pattern").zone(Card)];
    fixed Q3_YES_HINT Q3_YES_HINT_LINES = [
        l("wiz.q3.yes.hint", "Fewer messages. The peer is proven against the key you hold.",
          "README.md#which-pattern").zone(Card),
    ];
    fixed Q3_NO Q3_NO_LINES = [l("wiz.q3.no", "No, we have never met", "README.md#which-pattern").zone(Card)];
    fixed Q3_NO_HINT Q3_NO_HINT_LINES = [
        l("wiz.q3.no.hint", "Its key arrives in the handshake, and your code checks it.",
          "README.md#quickstart").zone(Card),
    ];

    // ── The wizard: the result card ──────────────────────────────────────
    fixed CARD_RECOMMENDED CARD_RECOMMENDED_LINES = [l("card.recommended", "recommended", "README.md#which-pattern").zone(Card)];
    fixed CARD_GETS CARD_GETS_LINES = [l("card.gets", "What you get", "docs/pqnoise.md#patterns").zone(Card)];
    /// The card's one orange element.
    fixed CARD_CAUTIONS CARD_CAUTIONS_LINES = [
        l("card.cautions", "Before you rely on it", "docs/pqnoise.md#patterns").zone(Card).warn(),
    ];
    fixed CARD_MORE CARD_MORE_LINES = [l("card.more", "All cautions, in full", "docs/pqnoise.md#patterns").zone(Card)];
    fixed CARD_CODE CARD_CODE_LINES = [
        l("card.code", "In your code, and the real bytes", "docs/pqnoise.md#deferred-authentication").zone(Card),
    ];
    fixed CARD_SUITE CARD_SUITE_LINES = [
        l("card.suite", "Suite: `MlKem768 · ChaChaPoly · Blake2b`, the Quickstart's. \
           [Which suite? ↓](#suite)", "README.md#quickstart").zone(Card),
    ];
    fixed CARD_TRACE CARD_TRACE_LINES = [
        l("card.trace", "Real bytes, [generated by hiss and pinned by test]({C}site/tests/fixtures.rs). \
           +16 marks an encrypted field with its tag.", "site/README.md").zone(Card),
    ];
    fixed CARD_LINK_PQ CARD_LINK_PQ_LINES = [
        l("card.link.pq", "[PQNoise in the README ↗]({T}README.md#pqnoise)", "README.md#pqnoise").zone(Card),
    ];
    fixed CARD_LINK_ALL CARD_LINK_ALL_LINES = [
        l("card.link.all", "[All patterns ↗]({T}README.md#which-pattern)", "README.md#which-pattern").zone(Card),
    ];
    fixed CARD_RESTART CARD_RESTART_LINES = [l("card.restart", "Start over ↺", "README.md#which-pattern").zone(Card)];
    /// Above an alternate's tab: `{pattern}` is the recommendation, then the
    /// alternate's note.
    fixed CARD_COMPARED CARD_COMPARED_LINES = [
        l("card.compared", "Compared with {pattern}:", "README.md#which-pattern").zone(Card),
    ];

    // ── The wizard: its controls ─────────────────────────────────────────
    fixed WIZ_CLOSE WIZ_CLOSE_LINES = [l("wiz.close", "Close ✕", "README.md#which-pattern").zone(Card)];
    /// The close button's accessible name.
    fixed WIZ_CLOSE_LABEL WIZ_CLOSE_LABEL_LINES = [l("wiz.close.label", "close", "README.md#which-pattern").zone(Card)];
    fixed WIZ_BACK WIZ_BACK_LINES = [l("wiz.back", "← Back", "README.md#which-pattern").zone(Card)];

    // ── The card's trace: real bytes (`tests/fixtures.rs`) ──────────────
    fixed TRACE_TITLE TRACE_TITLE_LINES = [l("trace.title", "Watch it run", "site/README.md#what-the-page-is").zone(Card)];
    fixed TRACE_REPLAY TRACE_REPLAY_LINES = [l("trace.replay", "Replay ⟳", "site/README.md#what-the-page-is").zone(Card)];
    /// The replay button's accessible name.
    fixed TRACE_REPLAY_LABEL TRACE_REPLAY_LABEL_LINES = [
        l("trace.replay.label", "replay the handshake", "site/README.md#what-the-page-is").zone(Card),
    ];
    fixed TRACE_YOU TRACE_YOU_LINES = [l("trace.you", "You", "README.md#which-pattern").zone(Card)];
    fixed TRACE_PEER TRACE_PEER_LINES = [l("trace.peer", "Peer", "README.md#which-pattern").zone(Card)];
    fixed TRACE_PRE TRACE_PRE_LINES = [
        l("trace.pre", "peer's key, known in advance", "README.md#which-pattern").zone(Card),
    ];
    /// A message preview's tooltip: `{n}` is the message's size.
    fixed TRACE_PREVIEW TRACE_PREVIEW_LINES = [
        l("trace.preview", "first 8 and last 4 of {n} bytes", "site/README.md#what-the-page-is").zone(Card),
    ];
    fixed TRACE_OPEN TRACE_OPEN_LINES = [l("trace.open", "channel open", "docs/pqnoise.md#deferred-authentication").zone(Card)];
    fixed TRACE_SESSION TRACE_SESSION_LINES = [l("trace.session", "session", "site/README.md#what-the-page-is").zone(Card)];
    /// You end pending.
    fixed TRACE_PENDING_PEERS TRACE_PENDING_PEERS_LINES = [
        l("trace.pending.peers", "◐ pending · peer's key not yet proven",
          "docs/pqnoise.md#deferred-authentication").zone(Card),
    ];
    /// The peer ends pending.
    fixed TRACE_PENDING_YOURS TRACE_PENDING_YOURS_LINES = [
        l("trace.pending.yours", "◐ pending · your key not yet proven",
          "docs/pqnoise.md#deferred-authentication").zone(Card),
    ];
    fixed TRACE_PING TRACE_PING_LINES = [l("trace.ping", "→ \"ping\", sealed", "site/README.md#what-the-page-is").zone(Card)];
    fixed TRACE_WHILE_PENDING TRACE_WHILE_PENDING_LINES = [
        l("trace.while.pending", "while pending", "docs/pqnoise.md#deferred-authentication").zone(Card),
    ];
    fixed TRACE_PONG TRACE_PONG_LINES = [
        l("trace.pong", "« ping » · ← \"pong\", sealed", "site/README.md#what-the-page-is").zone(Card),
    ];
    fixed TRACE_PONG_CONFIRMS TRACE_PONG_CONFIRMS_LINES = [
        l("trace.pong.confirms", "« ping » confirms your key · ← \"pong\", sealed",
          "docs/pqnoise.md#deferred-authentication").zone(Card),
    ];
    fixed TRACE_CONFIRMED TRACE_CONFIRMED_LINES = [
        l("trace.confirmed", "« pong » confirms the peer's key", "docs/pqnoise.md#deferred-authentication")
            .zone(Card),
    ];

    // ── Every card's "All cautions, in full" ends with these ─────────────
    /// Its `After` variant, with the hardening change, quotes the README's
    /// rewritten randomness sentence (and this line becomes its `Until`).
    fixed EVERY_CARD_RNG EVERY_CARD_RNG_LINES = [
        l("card.every.rng", "A predictable random-number generator on either side breaks both \
           secrecy and authentication.", "README.md#pqnoise docs/pqnoise.md#what-is-unstandardised-or-unproven")
            .zone(Card),
    ];
    fixed EVERY_CARD_PQ EVERY_CARD_PQ_LINES = [
        l("card.every.pq", "Pure ML-KEM, no hybrid mode: security rests on ML-KEM alone. PQNoise \
           is a published design (ACM CCS 2022), not yet a standard.",
          "README.md#pqnoise SECURITY.md#security-policy")
            .zone(Card)
            .quote(&[("SECURITY.md", "PQNoise is a published design (ACM CCS 2022), not yet a standard")]),
    ];
    fixed EVERY_CARD_AUDIT EVERY_CARD_AUDIT_LINES = [
        l("card.every.audit", "Unaudited and pre-1.0: use hiss at your own risk.", "README.md#security")
            .zone(Card),
    ];

    // ── llms.txt only ────────────────────────────────────────────────────
    fixed LLMS_STATUS LLMS_STATUS_LINES = [
        l("llms.status", "Unaudited, pre-1.0.", "README.md#security").zone(LlmsOnly),
    ];
}

/// The suite rows, in the README's order.
pub const SUITE_ROWS: [(&str, &str); 5] = [
    (SUITE_KEM_LABEL, SUITE_KEM),
    (SUITE_CIPHER_LABEL, SUITE_CIPHER),
    (SUITE_HASH_LABEL, SUITE_HASH),
    (SUITE_RNG_LABEL, SUITE_RNG),
    (SUITE_CLASSICAL_LABEL, SUITE_CLASSICAL),
];

/// The custody disclosure, in order (`None`: not shown at this build).
pub const CUSTODY: [Option<&str>; 8] = [
    CUSTODY_APPLE,
    Some(CUSTODY_MEMORY),
    CUSTODY_NO_ATTESTATION,
    CUSTODY_CI,
    CUSTODY_EXPOSED,
    CUSTODY_SHARED_KEM,
    CUSTODY_NO_SIGNER,
    Some(CUSTODY_OWN),
];

/// The Limits disclosure, in order.
pub const LIMITS: [&str; 10] = [
    LIMIT_AUDIT,
    LIMIT_HYBRID,
    LIMIT_STANDARD,
    LIMIT_PROOF,
    LIMIT_RNG,
    LIMIT_REPLAY,
    LIMIT_DATAGRAM,
    LIMIT_SIZES,
    LIMIT_SURFACE,
    LIMIT_MORE,
];

/// The footer, in order.
pub const FOOTER: [&str; 5] = [
    FOOT_CRATE,
    FOOT_TESTED,
    FOOT_REPORT,
    FOOT_PLAIN,
    FOOT_LICENSE,
];

/// What every card's "All cautions, in full" ends with.
pub const EVERY_CARD: [&str; 3] = [EVERY_CARD_RNG, EVERY_CARD_PQ, EVERY_CARD_AUDIT];

/// "Common cases" under the wizard: the README's "Reach for it when" words
/// (`common_cases_match_readme`), the pattern, and the caveat beside it.
pub struct Case {
    pub when: &'static str,
    pub pattern: &'static str,
    /// Links to the README instead of a card (no fixture).
    pub readme_only: bool,
    pub caveat: Option<&'static str>,
}

pub const CASES: [Case; 4] = [
    Case {
        when: "Neither side pre-knows the other",
        pattern: "pqXX",
        readme_only: false,
        caveat: None,
    },
    Case {
        when: "You already ship the server's key inside the client",
        pattern: "pqIK",
        readme_only: false,
        caveat: None,
    },
    Case {
        when: "Anonymous client, known server, and you want a reply",
        pattern: "pqNK",
        readme_only: false,
        caveat: None,
    },
    Case {
        when: "Devices enrolled in a ceremony that issued them a per-device secret",
        pattern: "pqIKpsk1",
        readme_only: true,
        caveat: Some("not in the PQNoise paper, and without a security proof."),
    },
];

/// `llms.txt`'s "Read next": label and URL.
pub const LLMS_READ_NEXT: [(&str, &str); 3] = [
    ("API", "https://docs.rs/hiss/{V}"),
    ("Security", "{T}SECURITY.md"),
    ("PQNoise wire format and limits", "{T}docs/pqnoise.md"),
];

/// The install line (`install_line_is_the_readmes`).
pub const INSTALL: &str = "cargo add hiss rand@0.10";

/// The Quickstart, in short: each code line group is, squashed, a substring
/// of `examples/quickstart.rs` (`code_block_is_the_quickstart`); the
/// comments are the README's.
pub const QUICKSTART_EXCERPT: &str = r#"hiss::noise! {
    pub PqXX as "pqXX"<MlKem768, ChaChaPoly, Blake2b> {
        -> e
        <- ekem, s
        -> skem, s
        <- skem
    }
}
// No I/O: each call hands you the bytes to send.
let (msg1, alice) =
    PqXX::initiator(alice_keys, PROLOGUE)
    .write_message_1()?;
// …
// Your policy accepts or rejects the claimed key.
let alice = alice.read_message_2_with(&msg2, |peer|
    accept(peer.into_unverified() == &bob_pub))?;
// …
// Bob confirms: Alice's first record proves her key.
let (m, mut bob) = bob.confirm(&wire[..n], &mut got)?;"#;

/// Fills a URL's placeholders.
pub fn expand(url: &str) -> String {
    url.replace("{T}", &format!("{REPO}/blob/v{HISS_VERSION}/"))
        .replace(
            "{A}",
            &format!("{REPO}/blob/hiss-apple-v{HISS_APPLE_VERSION}/hiss-apple/"),
        )
        .replace("{C}", &format!("{REPO}/blob/{SITE_COMMIT}/"))
        .replace("{V}", HISS_VERSION)
}

/// A piece of marked-up text.
#[derive(Debug, PartialEq, Eq)]
pub enum Seg<'a> {
    Text(&'a str),
    Code(&'a str),
    /// `(label, url)`, the URL still with its placeholders.
    Link(&'a str, &'a str),
}

/// Splits `[label](url)` links and `` `code` `` spans out of a text.
pub fn segments(t: &str) -> Vec<Seg<'_>> {
    let mut out = Vec::new();
    let mut rest = t;
    while !rest.is_empty() {
        let next = rest.find(['[', '`']).unwrap_or(rest.len());
        if next > 0 {
            out.push(Seg::Text(&rest[..next]));
            rest = &rest[next..];
            continue;
        }
        if let Some(r) = rest.strip_prefix('`') {
            let end = r.find('`').expect("a closed code span");
            out.push(Seg::Code(&r[..end]));
            rest = &r[end + 1..];
        } else {
            let close = rest.find("](").expect("a link is [label](url)");
            let end = rest[close..].find(')').expect("a closed link") + close;
            out.push(Seg::Link(&rest[1..close], &rest[close + 2..end]));
            rest = &rest[end + 1..];
        }
    }
    out
}

/// The text a reader sees: link labels kept, URLs and backticks dropped.
pub fn plain(t: &str) -> String {
    segments(t)
        .into_iter()
        .map(|s| match s {
            Seg::Text(x) | Seg::Code(x) | Seg::Link(x, _) => x,
        })
        .collect()
}
