//! The clatter side of the PQNoise checks: coin streams, a clatter party
//! that speaks the [`Peer`] protocol of hiss's shared driver, the pattern
//! table, and a clatter-to-clatter reference run that records every coin
//! each party draws.
//!
//! Shared by `clatter_interop.rs` (live, hiss against clatter) and
//! `generate_pqnoise_vectors.rs` (the `#[ignore]` generators of hiss's
//! frozen corpus).
//!
//! Also [`ClatterSha384`], the SHA-384 adapter: clatter does not ship
//! SHA-384.

#![allow(dead_code)] // each including test binary uses a different subset

use std::cell::{Cell, RefCell};
use std::collections::HashMap;

use clatter::bytearray::ByteArray;
use clatter::handshakepattern::{HandshakePattern, Token};
use clatter::traits::{Cipher as CCipher, Handshaker, Hash as CHash, Kem as CKem};
use clatter::transportstate::TransportState;
use clatter::{KeyPair, PqHandshakeCore};

use crate::pqnoise_common::{Peer, Tr};

// ── Coin streams ────────────────────────────────────────────────────

/// xorshift64* byte stream keyed by a label. Its only job is to be
/// deterministic: the corpus records the bytes actually drawn, so a replay
/// never needs this generator.
#[derive(Clone)]
pub struct Stream {
    s: u64,
    out: u64,
    left: u8,
}

impl Stream {
    pub fn new(label: u64) -> Self {
        Self {
            s: label ^ 0x2545_F491_4F6C_DD1D,
            out: 0,
            left: 0,
        }
    }
    pub fn byte(&mut self) -> u8 {
        if self.left == 0 {
            self.s ^= self.s >> 12;
            self.s ^= self.s << 25;
            self.s ^= self.s >> 27;
            self.out = self.s.wrapping_mul(0x2545_F491_4F6C_DD1D);
            self.left = 8;
        }
        self.left -= 1;
        (self.out >> (8 * self.left)) as u8
    }
    pub fn fill(&mut self, d: &mut [u8]) {
        d.iter_mut().for_each(|b| *b = self.byte());
    }
    /// The first `n` bytes of the stream.
    pub fn take(label: u64, n: usize) -> Vec<u8> {
        let mut v = vec![0; n];
        Stream::new(label).fill(&mut v);
        v
    }
}

struct Party {
    src: Stream,
    /// Every draw, in order, as the bytes handed out.
    log: Vec<Vec<u8>>,
}

thread_local! {
    static PARTIES: RefCell<HashMap<u64, Party>> = RefCell::new(HashMap::new());
    static CUR: Cell<u64> = const { Cell::new(0) };
}

/// Forget every party's stream position and log (one run's worth).
pub fn reset() {
    PARTIES.with(|p| p.borrow_mut().clear());
}

/// The draws party `label` has made since the last [`reset`].
pub fn draws(label: u64) -> Vec<Vec<u8>> {
    PARTIES.with(|p| {
        p.borrow()
            .get(&label)
            .map(|x| x.log.clone())
            .unwrap_or_default()
    })
}

/// clatter's RNG: `Default + Clone`, so the party it draws for is the one
/// last marked current. Every draw is logged.
#[derive(Default, Clone)]
pub struct CRng;

impl rand_core06::RngCore for CRng {
    fn next_u32(&mut self) -> u32 {
        let mut b = [0; 4];
        self.fill_bytes(&mut b);
        u32::from_le_bytes(b)
    }
    fn next_u64(&mut self) -> u64 {
        let mut b = [0; 8];
        self.fill_bytes(&mut b);
        u64::from_le_bytes(b)
    }
    fn fill_bytes(&mut self, d: &mut [u8]) {
        let id = CUR.get();
        PARTIES.with(|p| {
            let mut p = p.borrow_mut();
            let party = p.entry(id).or_insert_with(|| Party {
                src: Stream::new(id),
                log: Vec::new(),
            });
            party.src.fill(d);
            party.log.push(d.to_vec());
        });
    }
    fn try_fill_bytes(&mut self, d: &mut [u8]) -> Result<(), rand_core06::Error> {
        self.fill_bytes(d);
        Ok(())
    }
}

// Marker only: a test stream standing in for a CSPRNG.
impl rand_core06::CryptoRng for CRng {}

// ── Patterns ────────────────────────────────────────────────────────

use Token::{E, Ekem, S, Skem};

/// A PQNoise pattern as clatter takes it.
pub struct Shape {
    pub name: &'static str,
    pub pre_i: bool,
    pub pre_r: bool,
    pub i_msgs: &'static [&'static [Token]],
    pub r_msgs: &'static [&'static [Token]],
    /// The initiator message (1-based) whose end carries the `psk`.
    pub psk_at: Option<usize>,
}

/// The 13 hiss patterns clatter also implements (the paper's 12
/// interactive patterns and pqIKpsk1; clatter has 13 further PSK variants
/// hiss does not ship), written from the paper's Figure 2 and `docs/pqnoise.md`,
/// not from clatter's constructors (`clatter_interop.rs` compares the two).
pub const SHAPES: &[Shape] = &[
    Shape {
        name: "pqNN",
        pre_i: false,
        pre_r: false,
        i_msgs: &[&[E]],
        r_msgs: &[&[Ekem]],
        psk_at: None,
    },
    Shape {
        name: "pqNK",
        pre_i: false,
        pre_r: true,
        i_msgs: &[&[Skem, E]],
        r_msgs: &[&[Ekem]],
        psk_at: None,
    },
    Shape {
        name: "pqNX",
        pre_i: false,
        pre_r: false,
        i_msgs: &[&[E], &[Skem]],
        r_msgs: &[&[Ekem, S]],
        psk_at: None,
    },
    Shape {
        name: "pqKN",
        pre_i: true,
        pre_r: false,
        i_msgs: &[&[E]],
        r_msgs: &[&[Ekem, Skem]],
        psk_at: None,
    },
    Shape {
        name: "pqKK",
        pre_i: true,
        pre_r: true,
        i_msgs: &[&[Skem, E]],
        r_msgs: &[&[Ekem, Skem]],
        psk_at: None,
    },
    Shape {
        name: "pqKX",
        pre_i: true,
        pre_r: false,
        i_msgs: &[&[E], &[Skem]],
        r_msgs: &[&[Ekem, Skem, S]],
        psk_at: None,
    },
    Shape {
        name: "pqXN",
        pre_i: false,
        pre_r: false,
        i_msgs: &[&[E], &[S]],
        r_msgs: &[&[Ekem], &[Skem]],
        psk_at: None,
    },
    Shape {
        name: "pqXK",
        pre_i: false,
        pre_r: true,
        i_msgs: &[&[Skem, E], &[S]],
        r_msgs: &[&[Ekem], &[Skem]],
        psk_at: None,
    },
    Shape {
        name: "pqXX",
        pre_i: false,
        pre_r: false,
        i_msgs: &[&[E], &[Skem, S]],
        r_msgs: &[&[Ekem, S], &[Skem]],
        psk_at: None,
    },
    Shape {
        name: "pqIN",
        pre_i: false,
        pre_r: false,
        i_msgs: &[&[E, S]],
        r_msgs: &[&[Ekem, Skem]],
        psk_at: None,
    },
    Shape {
        name: "pqIK",
        pre_i: false,
        pre_r: true,
        i_msgs: &[&[Skem, E, S]],
        r_msgs: &[&[Ekem, Skem]],
        psk_at: None,
    },
    Shape {
        name: "pqIX",
        pre_i: false,
        pre_r: false,
        i_msgs: &[&[E, S], &[Skem]],
        r_msgs: &[&[Ekem, Skem, S]],
        psk_at: None,
    },
    Shape {
        name: "pqIKpsk1",
        pre_i: false,
        pre_r: true,
        i_msgs: &[&[Skem, E, S]],
        r_msgs: &[&[Ekem, Skem]],
        psk_at: Some(1),
    },
];

pub fn shape(name: &str) -> &'static Shape {
    SHAPES
        .iter()
        .find(|s| s.name == name)
        .unwrap_or_else(|| panic!("no shape {name}"))
}

impl Shape {
    pub fn n_msgs(&self) -> usize {
        self.i_msgs.len() + self.r_msgs.len()
    }
    pub fn i_static(&self) -> bool {
        self.pre_i || self.i_msgs.iter().any(|m| m.contains(&S))
    }
    pub fn r_static(&self) -> bool {
        self.pre_r || self.r_msgs.iter().any(|m| m.contains(&S))
    }
    /// clatter's pattern under its correct name. (For pqKN, clatter's own
    /// `noise_pqkn()` carries the name "pqNK"; see `clatter_interop.rs`.)
    pub fn pattern(&self) -> HandshakePattern {
        let base = self.name.trim_end_matches("psk1");
        let pre_i: &[Token] = if self.pre_i { &[S] } else { &[] };
        let pre_r: &[Token] = if self.pre_r { &[S] } else { &[] };
        let p = HandshakePattern::new(base, pre_i, pre_r, self.i_msgs, self.r_msgs);
        match self.psk_at {
            Some(n) => p.add_psks(&[n], self.name),
            None => p,
        }
    }
    /// The coins a role draws, in order: `("static", 0)` first if the role
    /// has a static key, then per token of each message it writes:
    /// `("e", k)` (`d ‖ z`, 64 bytes) and `("ekem" | "skem", k)` (`m`,
    /// 32 bytes).
    pub fn coin_plan(&self, initiator: bool) -> Vec<(&'static str, usize)> {
        let mut plan = Vec::new();
        if (initiator && self.i_static()) || (!initiator && self.r_static()) {
            plan.push(("static", 0));
        }
        let mine = if initiator { self.i_msgs } else { self.r_msgs };
        for (j, msg) in mine.iter().enumerate() {
            let k = if initiator { 2 * j + 1 } else { 2 * j + 2 };
            for tok in msg.iter() {
                match tok {
                    E => plan.push(("e", k)),
                    Ekem => plan.push(("ekem", k)),
                    Skem => plan.push(("skem", k)),
                    _ => {}
                }
            }
        }
        plan
    }
}

/// Byte length of one coin-plan entry.
pub fn coin_len(what: &str) -> usize {
    match what {
        "static" | "e" => 64,
        "ekem" | "skem" => 32,
        other => panic!("unknown coin use {other}"),
    }
}

/// Split a party's raw draws by its coin plan. ML-KEM key generation draws
/// `d` and `z` separately (two 32-byte draws), so an entry of 64 bytes
/// joins two draws. Panics if the draws do not follow the plan exactly.
pub fn split_draws(
    plan: &[(&'static str, usize)],
    raw: &[Vec<u8>],
) -> Vec<(&'static str, usize, Vec<u8>)> {
    let mut out = Vec::new();
    let mut it = raw.iter();
    for &(what, k) in plan {
        let mut bytes = Vec::new();
        while bytes.len() < coin_len(what) {
            let d = it
                .next()
                .unwrap_or_else(|| panic!("draws end before {what} of message {k}"));
            assert_eq!(
                d.len(),
                32,
                "{what} of message {k}: a draw of {} bytes",
                d.len()
            );
            bytes.extend_from_slice(d);
        }
        assert_eq!(bytes.len(), coin_len(what));
        out.push((what, k, bytes));
    }
    assert!(it.next().is_none(), "draws left over after the coin plan");
    out
}

// ── clatter party ───────────────────────────────────────────────────

/// One clatter party, speaking the shared driver's [`Peer`] protocol.
pub struct CParty<K: CKem, C: CCipher, H: CHash> {
    pub label: u64,
    pub hs: Option<PqHandshakeCore<K, K, C, H, CRng>>,
    pub ts: Option<TransportState<C, H>>,
}

impl<K: CKem, C: CCipher, H: CHash> CParty<K, C, H> {
    fn fin(&mut self) {
        if self.hs.as_ref().is_some_and(|h| h.is_finished()) {
            self.ts = Some(
                self.hs
                    .take()
                    .unwrap()
                    .finalize()
                    .expect("clatter finalize"),
            );
        }
    }
}

impl<K: CKem, C: CCipher, H: CHash> Peer for CParty<K, C, H> {
    fn write(&mut self, payload: &[u8]) -> Vec<u8> {
        CUR.set(self.label);
        let mut b = vec![0u8; 70000];
        let n = self
            .hs
            .as_mut()
            .expect("clatter: handshake already finished")
            .write_message(payload, &mut b)
            .expect("clatter write");
        b.truncate(n);
        self.fin();
        b
    }
    fn read(&mut self, msg: &[u8]) -> Vec<u8> {
        CUR.set(self.label);
        let mut b = vec![0u8; 70000];
        let n = self
            .hs
            .as_mut()
            .expect("clatter: handshake already finished")
            .read_message(msg, &mut b)
            .expect("clatter read");
        b.truncate(n);
        self.fin();
        b
    }
    fn send(&mut self, pt: &[u8]) -> Vec<u8> {
        CUR.set(self.label);
        let mut b = vec![0u8; pt.len() + 32];
        let n = self
            .ts
            .as_mut()
            .expect("clatter: no transport yet")
            .send(pt, &mut b)
            .expect("clatter send");
        b.truncate(n);
        b
    }
    fn recv(&mut self, ct: &[u8]) -> Vec<u8> {
        CUR.set(self.label);
        let mut b = vec![0u8; ct.len() + 1];
        let n = self
            .ts
            .as_mut()
            .expect("clatter: no transport yet")
            .receive(ct, &mut b)
            .expect("clatter receive");
        b.truncate(n);
        b
    }
    fn hash(&self) -> Vec<u8> {
        self.ts
            .as_ref()
            .expect("clatter: no transport yet")
            .get_handshake_hash()
            .as_slice()
            .to_vec()
    }
}

/// Per-run inputs on the clatter side.
pub struct Run<'a> {
    pub shape: &'a Shape,
    pub pattern: HandshakePattern,
    pub prologue: &'a [u8],
    pub psk: Option<[u8; 32]>,
    /// Coin-stream labels of the initiator and the responder.
    pub i_label: u64,
    pub r_label: u64,
}

/// The two clatter parties of a run, statics drawn first from each party's
/// own stream. Call [`reset`] before.
pub fn cparties<K: CKem, C: CCipher, H: CHash>(
    run: &Run<'_>,
) -> (CParty<K, C, H>, CParty<K, C, H>) {
    let keygen = |label: u64| {
        CUR.set(label);
        K::genkey_rng(&mut CRng).expect("clatter static keygen")
    };
    let ik: Option<KeyPair<K::PubKey, K::SecretKey>> =
        run.shape.i_static().then(|| keygen(run.i_label));
    let rk: Option<KeyPair<K::PubKey, K::SecretKey>> =
        run.shape.r_static().then(|| keygen(run.r_label));
    let ipub = ik
        .as_ref()
        .map(|k| K::PubKey::from_slice(k.public.as_slice()));
    let rpub = rk
        .as_ref()
        .map(|k| K::PubKey::from_slice(k.public.as_slice()));
    let mk = |init: bool, s, rs| {
        let mut hs = PqHandshakeCore::<K, K, C, H, CRng>::new(
            run.pattern.clone(),
            run.prologue,
            init,
            s,
            None,
            rs,
            None,
        )
        .expect("clatter new");
        if let Some(psk) = run.psk {
            hs.push_psk(&psk);
        }
        CParty {
            label: if init { run.i_label } else { run.r_label },
            hs: Some(hs),
            ts: None,
        }
    };
    let i = mk(true, ik, if run.shape.pre_r { rpub } else { None });
    let r = mk(false, rk, if run.shape.pre_i { ipub } else { None });
    (i, r)
}

/// clatter to clatter: the transcript in the shared driver's layout, from
/// payloads and transport plaintexts. Call [`reset`] before; afterwards
/// [`draws`] holds each party's coins.
pub fn reference<K: CKem, C: CCipher, H: CHash>(
    run: &Run<'_>,
    payloads: &[Vec<u8>],
    transport: &[Vec<u8>],
) -> Tr {
    let (mut i, mut r) = cparties::<K, C, H>(run);
    let mut t = Tr::new();
    for k in 1..=run.shape.n_msgs() {
        let (w, rd): (&mut dyn Peer, &mut dyn Peer) = if k % 2 == 1 {
            (&mut i, &mut r)
        } else {
            (&mut r, &mut i)
        };
        let m = w.write(&payloads[k - 1]);
        assert_eq!(rd.read(&m), payloads[k - 1], "clatter payload {k}");
        t.push(m);
    }
    for (n, pt) in transport.iter().enumerate() {
        let (w, rd): (&mut dyn Peer, &mut dyn Peer) = if n % 2 == 0 {
            (&mut i, &mut r)
        } else {
            (&mut r, &mut i)
        };
        let c = w.send(pt);
        assert_eq!(&rd.recv(&c), pt, "clatter record {n}");
        t.push(c);
    }
    assert_eq!(i.hash(), r.hash(), "clatter handshake hashes");
    t.push(i.hash());
    t
}

// ── SHA-384 ─────────────────────────────────────────────────────────

/// RustCrypto `sha2::Sha384` behind clatter's public `Hash` trait, which
/// clatter does not ship. The adapter sets the name `SHA384`, HASHLEN 48
/// (`Output`) and BLOCKLEN 128 (`Block`); those choices are hiss's.
/// clatter's own HMAC, HKDF, `InitializeSymmetric` and cipher-key truncation
/// (the first `key_len()` bytes of each HKDF output) run over it.
#[derive(Default, Clone)]
pub struct ClatterSha384(sha2::Sha384);

impl clatter::traits::CryptoComponent for ClatterSha384 {
    fn name() -> &'static str {
        "SHA384"
    }
}

impl CHash for ClatterSha384 {
    type Block = [u8; 128];
    type Output = clatter::bytearray::SensitiveByteArray<[u8; 48]>;

    fn input(&mut self, data: &[u8]) {
        sha2::Digest::update(&mut self.0, data);
    }

    fn result(self) -> Self::Output {
        Self::Output::from_slice(&sha2::Digest::finalize(self.0))
    }
}
