//! The fixture generator and its pinning test.
//!
//! `src/fixtures_data.in` is a frozen table of real handshake traces: every
//! byte was produced by hiss itself over the eight PQNoise patterns the
//! wizard can show (six outcomes plus the pqXK and pqIX alternates), over
//! `MlKem768, ChaChaPoly, Blake2b`, deterministically (ChaCha20 RNG, fixed
//! seeds, empty prologue, empty payloads). The shipped WASM never links
//! hiss — this file is where the page's numbers meet the crate:
//!
//! * `fixtures_match_hiss` regenerates the table in memory and fails if the
//!   committed file differs — a byte of a preview, a message length, a
//!   per-token size, a declaration or the pending side. The deploy workflow
//!   runs it before every build.
//! * `regenerate` (ignored) rewrites the file:
//!   `cargo test --test fixtures -- --ignored regenerate`
//!
//! Three things the page shows are tied to hiss here, not only to this
//! file's own bookkeeping:
//!
//! * the declaration: each `declare!` hands its tokens to `hiss::noise!`
//!   *and* keeps them as a string; the rendered declaration the page shows
//!   must equal that string, whitespace aside;
//! * the per-token sizes: every `s` field is checked against the real
//!   bytes — a field shown in the clear must hold the sender's static public
//!   key verbatim, a field shown encrypted must be `PK + 16` bytes that do
//!   not;
//! * the pending side: read off the *types* each role completes into
//!   (`Transport` or `PendingTransport`), never written by hand.

use std::fmt::Write as _;

use hiss::curve::Curve;
use hiss::noise::{Blake2b, ChaChaPoly, MlKem768, PendingTransport, Protocol, Transport};
use hiss::provider::{CryptoKeyProvider, EphemeralOnly};
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;

/// Declare a pattern with `hiss::noise!` and keep its exact tokens as a
/// string, so the declaration the page shows can be checked against the one
/// hiss compiled.
macro_rules! declare {
    ($src:ident = $($t:tt)*) => {
        hiss::noise! { $($t)* }
        const $src: &str = stringify!($($t)*);
    };
}

declare!(PQNN_SRC = pub PqNN as "pqNN"<MlKem768, ChaChaPoly, Blake2b> {
    -> e
    <- ekem
});
declare!(PQNK_SRC = pub PqNK as "pqNK"<MlKem768, ChaChaPoly, Blake2b> {
    <- s
    ...
    -> skem, e
    <- ekem
});
declare!(PQNX_SRC = pub PqNX as "pqNX"<MlKem768, ChaChaPoly, Blake2b> {
    -> e
    <- ekem, s
    -> skem
});
declare!(PQXN_SRC = pub PqXN as "pqXN"<MlKem768, ChaChaPoly, Blake2b> {
    -> e
    <- ekem
    -> s
    <- skem
});
declare!(PQXX_SRC = pub PqXX as "pqXX"<MlKem768, ChaChaPoly, Blake2b> {
    -> e
    <- ekem, s
    -> skem, s
    <- skem
});
declare!(PQIK_SRC = pub PqIK as "pqIK"<MlKem768, ChaChaPoly, Blake2b> {
    <- s
    ...
    -> skem, e, s
    <- ekem, skem
});
declare!(PQXK_SRC = pub PqXK as "pqXK"<MlKem768, ChaChaPoly, Blake2b> {
    <- s
    ...
    -> skem, e
    <- ekem
    -> s
    <- skem
});
declare!(PQIX_SRC = pub PqIX as "pqIX"<MlKem768, ChaChaPoly, Blake2b> {
    -> e, s
    <- ekem, skem, s
    -> skem
});

const SUITE: &str = "MlKem768, ChaChaPoly, Blake2b";
/// ML-KEM-768 encapsulation-key and ciphertext sizes, and the AEAD tag
/// (docs/pqnoise.md, § Suites and § Message sizes).
const PK: usize = 1184;
const CT: usize = 1088;
const TAG: usize = 16;

/// The page shows the simplest honest run: no prologue.
const PROLOGUE: &[u8] = &[];

type Prov = EphemeralOnly<ChaCha20Rng>;
type Pk = <MlKem768 as Curve>::PublicKey;
type Sk = <Prov as CryptoKeyProvider<MlKem768>>::PrivateKey;

fn provider(seed: u64) -> Prov {
    EphemeralOnly::new(ChaCha20Rng::seed_from_u64(seed))
}

/// A static key pair drawn from the party's own seeded provider.
fn static_pair(p: &mut Prov) -> (Sk, Pk) {
    let k = CryptoKeyProvider::<MlKem768>::generate_static_key(p).unwrap();
    let pk = CryptoKeyProvider::<MlKem768>::public_key(p, &k).unwrap();
    (k, pk)
}

/// What the page says about a pattern, independent of any run: its name,
/// type, pre-message and message token lists. The declaration and the
/// per-token sizes are both derived from it.
struct Spec {
    name: &'static str,
    ty: &'static str,
    pre: Option<&'static str>,
    msgs: &'static [&'static str],
    /// The tokens `hiss::noise!` actually compiled (from `declare!`).
    src: &'static str,
}

impl Spec {
    /// The `noise!` body the page renders after a highlighted
    /// `hiss::noise!`. Messages alternate, starting with the initiator.
    fn decl(&self) -> String {
        let mut s = format!(
            " {{\n    pub {} as \"{}\"<{SUITE}> {{\n",
            self.ty, self.name
        );
        if let Some(p) = self.pre {
            let _ = writeln!(s, "        {p}\n        ...");
        }
        for (i, m) in self.msgs.iter().enumerate() {
            let arrow = if i % 2 == 0 { "->" } else { "<-" };
            let _ = writeln!(s, "        {arrow} {m}");
        }
        s.push_str("    }\n}");
        let squash = |x: &str| x.split_whitespace().collect::<String>();
        assert_eq!(
            squash(&s),
            format!("{{{}}}", squash(self.src)),
            "{}: the declaration shown is not the one hiss compiled",
            self.name
        );
        s
    }
}

/// One token's bytes in a message (or the empty payload's tag).
struct Field {
    token: &'static str,
    off: usize,
    len: usize,
    /// `+16`: written under a key, so it carries its own tag.
    encrypted: bool,
}

/// docs/pqnoise.md § Message sizes, token by token, for an empty payload:
/// `e` and `ekem` always in clear; `s` and `skem` gain a tag once a key is
/// set, which happens after the first `ekem` or `skem` (no `psk` here).
fn fields(spec: &Spec) -> Vec<Vec<Field>> {
    let mut keyed = false;
    let mut out = Vec::new();
    for m in spec.msgs {
        let mut fs = Vec::new();
        let mut off = 0;
        for t in m.split(", ") {
            let (token, base, sets_key) = match t {
                "e" => ("e", PK, false),
                "s" => ("s", PK, false),
                "ekem" => ("ekem", CT, true),
                "skem" => ("skem", CT, true),
                other => panic!("{}: unexpected token {other}", spec.name),
            };
            let encrypted = keyed && matches!(token, "s" | "skem");
            let len = base + if encrypted { TAG } else { 0 };
            fs.push(Field {
                token,
                off,
                len,
                encrypted,
            });
            off += len;
            keyed |= sets_key;
        }
        if keyed {
            fs.push(Field {
                token: "tag",
                off,
                len: TAG,
                encrypted: false,
            });
        }
        out.push(fs);
    }
    out
}

fn fields_label(fs: &[Field]) -> String {
    fs.iter()
        .map(|f| match (f.token, f.encrypted) {
            ("tag", _) => format!("tag {}", f.len),
            (t, true) => format!("{t} {}+{TAG}", f.len - TAG),
            (t, false) => format!("{t} {}", f.len),
        })
        .collect::<Vec<_>>()
        .join(" · ")
}

/// Which role completed pending — read off the completion types.
trait Done {
    const PENDING: bool;
}
impl<P: Protocol> Done for Transport<P> {
    const PENDING: bool = false;
}
impl<P: Protocol> Done for PendingTransport<P> {
    const PENDING: bool = true;
}
#[derive(Clone, Copy, PartialEq, Debug)]
enum Pending {
    None,
    You,
    Peer,
}
fn pending_of<I: Done, R: Done>(_initiator: &I, _responder: &R) -> Pending {
    match (I::PENDING, R::PENDING) {
        (false, false) => Pending::None,
        (true, false) => Pending::You,
        (false, true) => Pending::Peer,
        (true, true) => panic!("both sides pending"),
    }
}

/// One captured message: sent by the initiator ("you")?, its tokens, bytes.
struct TMsg {
    to_peer: bool,
    tokens: &'static str,
    fields: String,
    bytes: Vec<u8>,
}

struct Trace {
    name: &'static str,
    decl: String,
    pre: Option<&'static str>,
    pending: Pending,
    msgs: Vec<TMsg>,
    session: Vec<u8>,
    ping: Vec<u8>,
    pong: Vec<u8>,
    overhead: usize,
}

/// The transport capture the page replays: "ping" from you, "pong" back.
struct Wire {
    session: Vec<u8>,
    ping: Vec<u8>,
    pong: Vec<u8>,
    overhead: usize,
}

/// Neither side pending: both hold a `Transport` already.
fn exchange<P: Protocol>(mut i: Transport<P>, mut r: Transport<P>) -> Wire {
    let overhead = Transport::<P>::OVERHEAD;
    let mut ping = vec![0u8; 4 + overhead];
    let mut pong = vec![0u8; 4 + overhead];
    let mut o = [0u8; 4];
    assert_eq!(i.send(b"ping", &mut ping).unwrap(), ping.len());
    let m = r.receive(&ping, &mut o).unwrap();
    assert_eq!(&o[..m], b"ping");
    assert_eq!(r.send(b"pong", &mut pong).unwrap(), pong.len());
    let m = i.receive(&pong, &mut o).unwrap();
    assert_eq!(&o[..m], b"pong");
    assert_eq!(i.session_id().as_ref(), r.session_id().as_ref());
    Wire {
        session: i.session_id().as_ref().to_vec(),
        ping,
        pong,
        overhead,
    }
}

/// The peer (responder) is pending: it confirms on your "ping".
fn exchange_peer_pending<P: Protocol>(mut i: Transport<P>, r: PendingTransport<P>) -> Wire {
    let overhead = Transport::<P>::OVERHEAD;
    let mut ping = vec![0u8; 4 + overhead];
    let mut pong = vec![0u8; 4 + overhead];
    let mut o = [0u8; 4];
    assert_eq!(i.send(b"ping", &mut ping).unwrap(), ping.len());
    let (m, mut r) = r.confirm(&ping, &mut o).expect("peer confirms on ping");
    assert_eq!(&o[..m], b"ping");
    assert_eq!(r.send(b"pong", &mut pong).unwrap(), pong.len());
    let m = i.receive(&pong, &mut o).unwrap();
    assert_eq!(&o[..m], b"pong");
    assert_eq!(i.session_id().as_ref(), r.session_id().as_ref());
    Wire {
        session: i.session_id().as_ref().to_vec(),
        ping,
        pong,
        overhead,
    }
}

/// You (the initiator) are pending: your "ping" goes out before the peer is
/// confirmed, and you confirm on its "pong".
fn exchange_you_pending<P: Protocol>(mut i: PendingTransport<P>, mut r: Transport<P>) -> Wire {
    let overhead = Transport::<P>::OVERHEAD;
    let mut ping = vec![0u8; 4 + overhead];
    let mut pong = vec![0u8; 4 + overhead];
    let mut o = [0u8; 4];
    assert_eq!(i.send(b"ping", &mut ping).unwrap(), ping.len());
    let m = r.receive(&ping, &mut o).unwrap();
    assert_eq!(&o[..m], b"ping");
    assert_eq!(r.send(b"pong", &mut pong).unwrap(), pong.len());
    let (m, i) = i.confirm(&pong, &mut o).expect("you confirm on pong");
    assert_eq!(&o[..m], b"pong");
    assert_eq!(i.session_id().as_ref(), r.session_id().as_ref());
    Wire {
        session: i.session_id().as_ref().to_vec(),
        ping,
        pong,
        overhead,
    }
}

/// Assemble a trace, checking every derived field against the real bytes.
/// `i_pub` / `r_pub`: the initiator's and responder's static public keys,
/// where they have one.
fn build(
    spec: &Spec,
    msgs: Vec<Vec<u8>>,
    i_pub: Option<&Pk>,
    r_pub: Option<&Pk>,
    pending: Pending,
    wire: Wire,
) -> Trace {
    let decl = spec.decl();
    let fs = fields(spec);
    assert_eq!(msgs.len(), spec.msgs.len(), "{}: message count", spec.name);
    let mut out = Vec::new();
    for (n, ((bytes, toks), f)) in msgs.into_iter().zip(spec.msgs).zip(&fs).enumerate() {
        let to_peer = n % 2 == 0;
        let total: usize = f.iter().map(|x| x.len).sum();
        assert_eq!(
            total,
            bytes.len(),
            "{} msg {}: field sizes",
            spec.name,
            n + 1
        );
        for x in f.iter().filter(|x| x.token == "s") {
            let key = if to_peer { i_pub } else { r_pub }
                .unwrap_or_else(|| panic!("{} msg {}: `s` with no static", spec.name, n + 1));
            let shown = &bytes[x.off..x.off + PK];
            if x.encrypted {
                assert_eq!(x.len, PK + TAG, "{} msg {}: encrypted s", spec.name, n + 1);
                assert_ne!(
                    shown,
                    key.as_ref(),
                    "{} msg {}: s shown encrypted is in clear",
                    spec.name,
                    n + 1
                );
            } else {
                assert_eq!(
                    shown,
                    key.as_ref(),
                    "{} msg {}: s shown in clear is not the key",
                    spec.name,
                    n + 1
                );
            }
        }
        out.push(TMsg {
            to_peer,
            tokens: toks,
            fields: fields_label(f),
            bytes,
        });
    }
    Trace {
        name: spec.name,
        decl,
        pre: spec.pre,
        pending,
        msgs: out,
        session: wire.session,
        ping: wire.ping,
        pong: wire.pong,
        overhead: wire.overhead,
    }
}

// Seeds 0xC1..0xC8 (you) and 0xD1..0xD8 (peer): one pair per pattern.

fn trace_pq_nn() -> Trace {
    let spec = Spec {
        name: "pqNN",
        ty: "PqNN",
        pre: None,
        msgs: &["e", "ekem"],
        src: PQNN_SRC,
    };
    let (m1, i) = PqNN::initiator(provider(0xC1), PROLOGUE)
        .write_message_1()
        .unwrap();
    let r = PqNN::responder(provider(0xD1), PROLOGUE)
        .read_message_1(&m1)
        .unwrap();
    let (m2, rt) = r.write_message_2().unwrap();
    let it = i.read_message_2(&m2).unwrap();
    assert_eq!((m1.len(), m2.len()), (PqNN::MSG1_SIZE, PqNN::MSG2_SIZE));
    let pending = pending_of(&it, &rt);
    let wire = exchange(it, rt);
    build(
        &spec,
        vec![m1.to_vec(), m2.to_vec()],
        None,
        None,
        pending,
        wire,
    )
}

fn trace_pq_nk() -> Trace {
    let spec = Spec {
        name: "pqNK",
        ty: "PqNK",
        pre: Some("<- s"),
        msgs: &["skem, e", "ekem"],
        src: PQNK_SRC,
    };
    let mut rp = provider(0xD2);
    let (rs, rpk) = static_pair(&mut rp);
    let (m1, i) = PqNK::initiator(provider(0xC2), PROLOGUE, rpk.clone())
        .write_message_1()
        .unwrap();
    let r = PqNK::responder(rp, PROLOGUE, rs)
        .unwrap()
        .read_message_1(&m1)
        .unwrap();
    let (m2, rt) = r.write_message_2().unwrap();
    let it = i.read_message_2(&m2).unwrap();
    assert_eq!((m1.len(), m2.len()), (PqNK::MSG1_SIZE, PqNK::MSG2_SIZE));
    let pending = pending_of(&it, &rt);
    let wire = exchange(it, rt);
    build(
        &spec,
        vec![m1.to_vec(), m2.to_vec()],
        None,
        Some(&rpk),
        pending,
        wire,
    )
}

fn trace_pq_nx() -> Trace {
    let spec = Spec {
        name: "pqNX",
        ty: "PqNX",
        pre: None,
        msgs: &["e", "ekem, s", "skem"],
        src: PQNX_SRC,
    };
    let mut rp = provider(0xD3);
    let (rs, rpk) = static_pair(&mut rp);
    let (m1, i) = PqNX::initiator(provider(0xC3), PROLOGUE)
        .write_message_1()
        .unwrap();
    let r = PqNX::responder(rp, PROLOGUE).read_message_1(&m1).unwrap();
    let (m2, r) = r.write_message_2(rs).unwrap();
    let i = i.read_message_2(&m2).unwrap();
    let (m3, it) = i.write_message_3().unwrap();
    let rt = r.read_message_3(&m3).unwrap();
    assert_eq!(
        (m1.len(), m2.len(), m3.len()),
        (PqNX::MSG1_SIZE, PqNX::MSG2_SIZE, PqNX::MSG3_SIZE)
    );
    let pending = pending_of(&it, &rt);
    let wire = exchange_you_pending(it, rt);
    build(
        &spec,
        vec![m1.to_vec(), m2.to_vec(), m3.to_vec()],
        None,
        Some(&rpk),
        pending,
        wire,
    )
}

fn trace_pq_xn() -> Trace {
    let spec = Spec {
        name: "pqXN",
        ty: "PqXN",
        pre: None,
        msgs: &["e", "ekem", "s", "skem"],
        src: PQXN_SRC,
    };
    let mut ip = provider(0xC4);
    let (is, ipk) = static_pair(&mut ip);
    let (m1, i) = PqXN::initiator(ip, PROLOGUE).write_message_1().unwrap();
    let r = PqXN::responder(provider(0xD4), PROLOGUE)
        .read_message_1(&m1)
        .unwrap();
    let (m2, r) = r.write_message_2().unwrap();
    let i = i.read_message_2(&m2).unwrap();
    let (m3, i) = i.write_message_3(is).unwrap();
    let r = r.read_message_3(&m3).unwrap();
    let (m4, rt) = r.write_message_4().unwrap();
    let it = i.read_message_4(&m4).unwrap();
    assert_eq!(
        (m1.len(), m2.len(), m3.len(), m4.len()),
        (
            PqXN::MSG1_SIZE,
            PqXN::MSG2_SIZE,
            PqXN::MSG3_SIZE,
            PqXN::MSG4_SIZE
        )
    );
    let pending = pending_of(&it, &rt);
    let wire = exchange_peer_pending(it, rt);
    build(
        &spec,
        vec![m1.to_vec(), m2.to_vec(), m3.to_vec(), m4.to_vec()],
        Some(&ipk),
        None,
        pending,
        wire,
    )
}

fn trace_pq_xx() -> Trace {
    let spec = Spec {
        name: "pqXX",
        ty: "PqXX",
        pre: None,
        msgs: &["e", "ekem, s", "skem, s", "skem"],
        src: PQXX_SRC,
    };
    let mut ip = provider(0xC5);
    let (is, ipk) = static_pair(&mut ip);
    let mut rp = provider(0xD5);
    let (rs, rpk) = static_pair(&mut rp);
    let (m1, i) = PqXX::initiator(ip, PROLOGUE).write_message_1().unwrap();
    let r = PqXX::responder(rp, PROLOGUE).read_message_1(&m1).unwrap();
    let (m2, r) = r.write_message_2(rs).unwrap();
    let i = i.read_message_2(&m2).unwrap();
    let (m3, i) = i.write_message_3(is).unwrap();
    let r = r.read_message_3(&m3).unwrap();
    let (m4, rt) = r.write_message_4().unwrap();
    let it = i.read_message_4(&m4).unwrap();
    assert_eq!(
        (m1.len(), m2.len(), m3.len(), m4.len()),
        (
            PqXX::MSG1_SIZE,
            PqXX::MSG2_SIZE,
            PqXX::MSG3_SIZE,
            PqXX::MSG4_SIZE
        )
    );
    let pending = pending_of(&it, &rt);
    let wire = exchange_peer_pending(it, rt);
    build(
        &spec,
        vec![m1.to_vec(), m2.to_vec(), m3.to_vec(), m4.to_vec()],
        Some(&ipk),
        Some(&rpk),
        pending,
        wire,
    )
}

fn trace_pq_ik() -> Trace {
    let spec = Spec {
        name: "pqIK",
        ty: "PqIK",
        pre: Some("<- s"),
        msgs: &["skem, e, s", "ekem, skem"],
        src: PQIK_SRC,
    };
    let mut ip = provider(0xC6);
    let (is, ipk) = static_pair(&mut ip);
    let mut rp = provider(0xD6);
    let (rs, rpk) = static_pair(&mut rp);
    let (m1, i) = PqIK::initiator(ip, PROLOGUE, rpk.clone())
        .write_message_1(is)
        .unwrap();
    let r = PqIK::responder(rp, PROLOGUE, rs)
        .unwrap()
        .read_message_1(&m1)
        .unwrap();
    let (m2, rt) = r.write_message_2().unwrap();
    let it = i.read_message_2(&m2).unwrap();
    assert_eq!((m1.len(), m2.len()), (PqIK::MSG1_SIZE, PqIK::MSG2_SIZE));
    let pending = pending_of(&it, &rt);
    let wire = exchange_peer_pending(it, rt);
    build(
        &spec,
        vec![m1.to_vec(), m2.to_vec()],
        Some(&ipk),
        Some(&rpk),
        pending,
        wire,
    )
}

fn trace_pq_xk() -> Trace {
    let spec = Spec {
        name: "pqXK",
        ty: "PqXK",
        pre: Some("<- s"),
        msgs: &["skem, e", "ekem", "s", "skem"],
        src: PQXK_SRC,
    };
    let mut ip = provider(0xC7);
    let (is, ipk) = static_pair(&mut ip);
    let mut rp = provider(0xD7);
    let (rs, rpk) = static_pair(&mut rp);
    let (m1, i) = PqXK::initiator(ip, PROLOGUE, rpk.clone())
        .write_message_1()
        .unwrap();
    let r = PqXK::responder(rp, PROLOGUE, rs)
        .unwrap()
        .read_message_1(&m1)
        .unwrap();
    let (m2, r) = r.write_message_2().unwrap();
    let i = i.read_message_2(&m2).unwrap();
    let (m3, i) = i.write_message_3(is).unwrap();
    let r = r.read_message_3(&m3).unwrap();
    let (m4, rt) = r.write_message_4().unwrap();
    let it = i.read_message_4(&m4).unwrap();
    assert_eq!(
        (m1.len(), m2.len(), m3.len(), m4.len()),
        (
            PqXK::MSG1_SIZE,
            PqXK::MSG2_SIZE,
            PqXK::MSG3_SIZE,
            PqXK::MSG4_SIZE
        )
    );
    let pending = pending_of(&it, &rt);
    let wire = exchange_peer_pending(it, rt);
    build(
        &spec,
        vec![m1.to_vec(), m2.to_vec(), m3.to_vec(), m4.to_vec()],
        Some(&ipk),
        Some(&rpk),
        pending,
        wire,
    )
}

fn trace_pq_ix() -> Trace {
    let spec = Spec {
        name: "pqIX",
        ty: "PqIX",
        pre: None,
        msgs: &["e, s", "ekem, skem, s", "skem"],
        src: PQIX_SRC,
    };
    let mut ip = provider(0xC8);
    let (is, ipk) = static_pair(&mut ip);
    let mut rp = provider(0xD8);
    let (rs, rpk) = static_pair(&mut rp);
    let (m1, i) = PqIX::initiator(ip, PROLOGUE).write_message_1(is).unwrap();
    let r = PqIX::responder(rp, PROLOGUE).read_message_1(&m1).unwrap();
    let (m2, r) = r.write_message_2(rs).unwrap();
    let i = i.read_message_2(&m2).unwrap();
    let (m3, it) = i.write_message_3().unwrap();
    let rt = r.read_message_3(&m3).unwrap();
    assert_eq!(
        (m1.len(), m2.len(), m3.len()),
        (PqIX::MSG1_SIZE, PqIX::MSG2_SIZE, PqIX::MSG3_SIZE)
    );
    let pending = pending_of(&it, &rt);
    let wire = exchange_you_pending(it, rt);
    build(
        &spec,
        vec![m1.to_vec(), m2.to_vec(), m3.to_vec()],
        Some(&ipk),
        Some(&rpk),
        pending,
        wire,
    )
}

/// Every trace the page can show — the eight PQNoise patterns.
fn traces() -> Vec<Trace> {
    vec![
        trace_pq_nn(),
        trace_pq_nk(),
        trace_pq_nx(),
        trace_pq_xn(),
        trace_pq_xx(),
        trace_pq_ik(),
        trace_pq_xk(),
        trace_pq_ix(),
    ]
}

fn hex(bytes: &[u8]) -> String {
    let mut s = String::new();
    for (i, b) in bytes.iter().enumerate() {
        if i > 0 {
            s.push(' ');
        }
        let _ = write!(s, "{b:02x}");
    }
    s
}

/// First eight bytes as spaced hex, with an ellipsis when truncated.
fn preview(bytes: &[u8]) -> String {
    if bytes.len() <= 8 {
        return hex(bytes);
    }
    format!("{} …", hex(&bytes[..8]))
}

/// A handshake message: its first eight and last four bytes.
fn ends(bytes: &[u8]) -> String {
    if bytes.len() <= 12 {
        return hex(bytes);
    }
    format!("{} … {}", hex(&bytes[..8]), hex(&bytes[bytes.len() - 4..]))
}

fn render(traces: &[Trace]) -> String {
    let mut out = String::new();
    out.push_str(
        "// @generated by tests/fixtures.rs — do not edit by hand.\n\
         //   regenerate: cargo test --test fixtures -- --ignored regenerate\n\
         //\n\
         // Every byte below was produced by hiss itself (PQNoise over MlKem768 ·\n\
         // ChaChaPoly · Blake2b, ChaCha20 RNG with fixed seeds, empty prologue,\n\
         // empty payloads) and is pinned against the crate by the\n\
         // `fixtures_match_hiss` test on every deploy.\n\
         \n\
         pub static FIXTURES: &[Fixture] = &[\n",
    );
    for t in traces {
        let _ = writeln!(out, "    Fixture {{");
        let _ = writeln!(out, "        name: \"{}\",", t.name);
        let _ = writeln!(out, "        decl: r#\"{}\"#,", t.decl);
        match t.pre {
            Some(p) => {
                let _ = writeln!(out, "        pre: Some(\"{p}\"),");
            }
            None => {
                let _ = writeln!(out, "        pre: None,");
            }
        }
        let pending = match t.pending {
            Pending::None => "None",
            Pending::You => "Some(Side::You)",
            Pending::Peer => "Some(Side::Peer)",
        };
        let _ = writeln!(out, "        pending: {pending},");
        let _ = writeln!(out, "        msgs: &[");
        for m in &t.msgs {
            let dir = if m.to_peer { "ToPeer" } else { "FromPeer" };
            let _ = writeln!(out, "            Msg {{");
            let _ = writeln!(out, "                dir: Dir::{dir},");
            let _ = writeln!(out, "                tokens: \"{}\",", m.tokens);
            let _ = writeln!(out, "                size: {},", m.bytes.len());
            let _ = writeln!(out, "                fields: \"{}\",", m.fields);
            let _ = writeln!(out, "                preview: \"{}\",", ends(&m.bytes));
            let _ = writeln!(out, "            }},");
        }
        let _ = writeln!(out, "        ],");
        let _ = writeln!(out, "        session: \"{}\",", preview(&t.session));
        let _ = writeln!(out, "        ping_ct: \"{}\",", preview(&t.ping));
        let _ = writeln!(out, "        pong_ct: \"{}\",", preview(&t.pong));
        let _ = writeln!(out, "        overhead: {},", t.overhead);
        let _ = writeln!(out, "    }},");
    }
    out.push_str("];\n");
    out
}

fn data_path() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/fixtures_data.in")
}

/// The pin: the committed table is exactly what hiss produces today.
#[test]
fn fixtures_match_hiss() {
    let expected = render(&traces());
    let committed = std::fs::read_to_string(data_path()).expect(
        "src/fixtures_data.in is missing — generate it with \
         `cargo test --test fixtures -- --ignored regenerate`",
    );
    assert_eq!(
        committed, expected,
        "src/fixtures_data.in no longer matches what hiss produces; \
         regenerate with `cargo test --test fixtures -- --ignored regenerate` \
         and review the page against the new numbers",
    );
}

/// The pending side the page draws, per pattern — as the types say, and as
/// docs/pqnoise.md's pattern table says.
#[test]
fn pending_sides() {
    let got: Vec<_> = traces().iter().map(|t| (t.name, t.pending)).collect();
    assert_eq!(
        got,
        [
            ("pqNN", Pending::None),
            ("pqNK", Pending::None),
            ("pqNX", Pending::You),
            ("pqXN", Pending::Peer),
            ("pqXX", Pending::Peer),
            ("pqIK", Pending::Peer),
            ("pqXK", Pending::Peer),
            ("pqIX", Pending::You),
        ]
    );
}

/// The noscript fallback in index.html shows pqXX's declaration by hand:
/// it must be the one hiss compiled (whitespace and HTML escapes aside).
#[test]
fn noscript_declaration_is_pq_xx() {
    let html = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("index.html"),
    )
    .unwrap();
    let noscript = html
        .split("<noscript>")
        .nth(1)
        .and_then(|rest| rest.split("</noscript>").next())
        .expect("index.html has a <noscript> block");
    let code = noscript
        .split("<code>")
        .nth(1)
        .and_then(|rest| rest.split("</code>").next())
        .expect("the noscript block shows a declaration");
    let mut text = String::new();
    let mut in_tag = false;
    for c in code.chars() {
        match c {
            '<' => in_tag = true,
            '>' if in_tag => in_tag = false,
            _ if !in_tag => text.push(c),
            _ => {}
        }
    }
    let text = text
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&");
    let squash = |x: &str| x.split_whitespace().collect::<String>();
    assert_eq!(
        squash(&text),
        format!("hiss::noise!{{{}}}", squash(PQXX_SRC)),
        "index.html's noscript declaration is not pqXX as hiss compiled it",
    );
}

/// Rewrite the table. Ignored so it only runs on demand.
#[test]
#[ignore = "writes src/fixtures_data.in; run explicitly to regenerate"]
fn regenerate() {
    std::fs::write(data_path(), render(&traces())).unwrap();
}
