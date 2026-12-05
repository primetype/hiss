//! One hiss-side driver for every PQNoise pattern, shared by two harnesses:
//!
//! * `tests/pqnoise_kat.rs` (this crate) replays frozen vectors: the peer is
//!   a recording, and every byte hiss writes must equal the frozen bytes;
//! * `hiss-interop/tests/clatter_interop.rs` runs hiss against a live
//!   clatter peer and compares the whole transcript with a clatter-to-clatter
//!   run on the same coins.
//!
//! Both include this file, so the same code drives hiss in both. It uses
//! only hiss's public API as `noise!` generates it.
//!
//! **Coin order.** Each hiss party draws from one scripted stream: its
//! static key first, if the role has one (ML-KEM key generation: `d`, then
//! `z`), then, token by token in the messages it writes, `d` and `z` for an
//! `e` and `m` for each `ekem` and `skem`. That is the order hiss and clatter
//! both draw in (`docs/pqnoise.md`, § Randomness: coin order).
//!
//! **Run shape.** Every handshake message carries a payload whose size the
//! suite instantiation fixes (`[a b c d]`, by message number). After the
//! handshake, four transport records: initiator, responder, initiator
//! (empty), responder. hiss writes its first record before it reads its
//! peer's first record, in both roles, so a pending side — initiator
//! (pqNX, pqKX, pqIX) or responder (pqKN, pqKK, pqXN, pqXK, pqXX, pqIN,
//! pqIK, pqIKpsk1) — always encrypts that record with
//! `PendingTransport::send`, then confirms on its peer's first record and
//! `vouch`es for every payload it read as `Claimed`. The peer still sees
//! the records in wire order. The handshake hash (`session_id`) is
//! compared with the peer's. pqN, being one-way, has two initiator records
//! and no responder record.

#![allow(dead_code)] // each including harness uses a different subset

use std::cell::Cell;
use std::convert::Infallible;
use std::rc::Rc;

use hiss::noise::{Claimed, HandshakeError, PendingTransport, Protocol, Transport};
use rand::{TryCryptoRng, TryRng};

thread_local! {
    /// pqIK / pqIKpsk1 responder: read message 1 through the staged
    /// `read_message_1_intro` / `complete` pair instead of the one-shot
    /// read. A thread-local, not a field of [`Inputs`], so that the other
    /// harness including this file is untouched; libtest runs each test on
    /// its own thread, so a test that sets it affects only itself.
    pub static STAGED: Cell<bool> = const { Cell::new(false) };
    /// How many times a responder arm took the staged branch on this
    /// thread, so a test that sets [`STAGED`] can prove it was honoured.
    pub static STAGED_ARMS: Cell<usize> = const { Cell::new(0) };
}

/// Whether the staged read is switched on for this thread; counts the arm.
pub fn staged_arm() -> bool {
    let on = STAGED.with(Cell::get);
    if on {
        STAGED_ARMS.with(|n| n.set(n.get() + 1));
    }
    on
}

/// The bytes of the transcript, in wire order: handshake messages, then the
/// transport records, then the handshake hash.
pub type Tr = Vec<Vec<u8>>;

/// A scripted coin stream. Panics when exhausted; [`Coins::used`] reports
/// how far it got, so a caller can insist that every coin was consumed.
#[derive(Clone)]
pub struct Coins {
    bytes: Rc<Vec<u8>>,
    pos: Rc<Cell<usize>>,
}

impl Coins {
    pub fn new(bytes: Vec<u8>) -> Self {
        Self {
            bytes: Rc::new(bytes),
            pos: Rc::new(Cell::new(0)),
        }
    }
    /// Bytes drawn so far, by every clone of this stream.
    pub fn used(&self) -> usize {
        self.pos.get()
    }
    pub fn len(&self) -> usize {
        self.bytes.len()
    }
}

impl TryRng for Coins {
    type Error = Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        let mut b = [0; 4];
        self.try_fill_bytes(&mut b)?;
        Ok(u32::from_le_bytes(b))
    }
    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        let mut b = [0; 8];
        self.try_fill_bytes(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        let at = self.pos.get();
        let end = at + dst.len();
        assert!(
            end <= self.bytes.len(),
            "coin stream exhausted: {} bytes asked at offset {at} of {}",
            dst.len(),
            self.bytes.len()
        );
        dst.copy_from_slice(&self.bytes[at..end]);
        self.pos.set(end);
        Ok(())
    }
}

// Marker only: a scripted stream stands in for a CSPRNG in tests.
impl TryCryptoRng for Coins {}

/// What the hiss party is given.
pub struct Inputs {
    pub prologue: Vec<u8>,
    pub psk: Option<[u8; 32]>,
    /// The other party's static seed (`d ‖ z`), when the hiss party must
    /// know its public key before the handshake (a pre-message).
    pub peer_static_seed: Option<[u8; 64]>,
    /// Payload of handshake message `k` at index `k - 1`.
    pub payloads: Vec<Vec<u8>>,
    /// Transport plaintexts in the order of [the run shape](self).
    pub transport: Vec<Vec<u8>>,
    /// The hiss party's coins.
    pub coins: Coins,
}

impl Inputs {
    pub fn payload(&self, k: usize) -> &[u8] {
        &self.payloads[k - 1]
    }
    /// Payload `k` as the fixed-size array the generated API takes. The
    /// conversion is a check: a payload whose length differs from the size
    /// the pattern declares cannot be replayed.
    pub fn pla<const N: usize>(&self, k: usize) -> [u8; N] {
        self.payload(k).try_into().unwrap_or_else(|_| {
            panic!(
                "payload {k} is {} bytes; the pattern declares {N}",
                self.payload(k).len()
            )
        })
    }
}

/// The other side of the handshake.
pub trait Peer {
    /// Write the peer's next handshake message, carrying `payload`.
    fn write(&mut self, payload: &[u8]) -> Vec<u8>;
    /// Read hiss's handshake message; returns the payload the peer got.
    fn read(&mut self, msg: &[u8]) -> Vec<u8>;
    /// Encrypt a transport record from the peer.
    fn send(&mut self, pt: &[u8]) -> Vec<u8>;
    /// Decrypt a transport record from hiss.
    fn recv(&mut self, ct: &[u8]) -> Vec<u8>;
    /// The peer's handshake hash.
    fn hash(&self) -> Vec<u8>;
}

/// A received handshake message as the fixed-size array the generated
/// reader takes; the conversion checks the length.
pub fn arr<const N: usize>(v: &[u8]) -> &[u8; N] {
    v.try_into()
        .unwrap_or_else(|_| panic!("message is {} bytes; the pattern makes {N}", v.len()))
}

/// The peer writes message `k`; hiss will read it.
pub fn get(p: &mut dyn Peer, inp: &Inputs, k: usize, t: &mut Tr) -> Vec<u8> {
    let m = p.write(inp.payload(k));
    t.push(m.clone());
    m
}

/// hiss wrote message `k`; the peer reads it.
pub fn put(p: &mut dyn Peer, inp: &Inputs, m: &[u8], k: usize, t: &mut Tr) {
    assert_eq!(p.read(m), inp.payload(k), "payload {k} as the peer read it");
    t.push(m.to_vec());
}

/// A plain payload: hiss read it as authenticated, or from an anonymous
/// sender.
pub fn plain<const N: usize>(got: [u8; N], inp: &Inputs, k: usize) {
    assert_eq!(&got[..], inp.payload(k), "payload {k} as hiss read it");
}

/// A `Claimed` payload, released only by the confirmed transport of its own
/// handshake.
pub fn vouched<P: Protocol, const N: usize>(
    tr: &Transport<P>,
    c: Claimed<[u8; N]>,
    inp: &Inputs,
    k: usize,
) {
    assert_eq!(&c.unverified()[..], inp.payload(k), "claimed payload {k}");
    let v = tr
        .vouch(c)
        .expect("vouch by the transport of the same handshake");
    assert_eq!(&v[..], inp.payload(k));
}

fn seal(n: usize) -> Vec<u8> {
    vec![0u8; n + 16]
}

/// How a role completes: confirmed, or pending until the peer's first
/// record.
pub trait Fin<P: Protocol>: Sized {
    fn send1(&mut self, pt: &[u8]) -> Vec<u8>;
    fn recv1(self, ct: &[u8]) -> (Vec<u8>, Transport<P>);
}

impl<P: Protocol> Fin<P> for Transport<P> {
    fn send1(&mut self, pt: &[u8]) -> Vec<u8> {
        tsend(self, pt)
    }
    fn recv1(mut self, ct: &[u8]) -> (Vec<u8>, Transport<P>) {
        let pt = trecv(&mut self, ct);
        (pt, self)
    }
}

impl<P: Protocol> Fin<P> for PendingTransport<P> {
    fn send1(&mut self, pt: &[u8]) -> Vec<u8> {
        let mut b = seal(pt.len());
        let n = self.send(pt, &mut b).expect("pending send");
        b.truncate(n);
        b
    }
    fn recv1(self, ct: &[u8]) -> (Vec<u8>, Transport<P>) {
        let mut b = vec![0u8; ct.len()];
        let (n, tr) = self
            .confirm(ct, &mut b)
            .map_err(HandshakeError::from)
            .expect("confirm on the peer's first record");
        b.truncate(n);
        (b, tr)
    }
}

pub fn tsend<P: Protocol>(tr: &mut Transport<P>, pt: &[u8]) -> Vec<u8> {
    let mut b = seal(pt.len());
    let n = tr.send(pt, &mut b).expect("transport send");
    b.truncate(n);
    b
}

pub fn trecv<P: Protocol>(tr: &mut Transport<P>, ct: &[u8]) -> Vec<u8> {
    let mut b = vec![0u8; ct.len()];
    let n = tr.receive(ct, &mut b).expect("transport receive");
    b.truncate(n);
    b
}

/// hiss is the initiator: records I1, R1, I2, R2, then the hash.
pub fn fin_i<P: Protocol, F: Fin<P>>(
    mut f: F,
    inp: &Inputs,
    p: &mut dyn Peer,
    t: &mut Tr,
) -> Transport<P> {
    let x = &inp.transport;
    let c = f.send1(&x[0]);
    assert_eq!(p.recv(&c), x[0], "record I1 as the peer read it");
    t.push(c);
    let c = p.send(&x[1]);
    let (pt, mut tr) = f.recv1(&c);
    assert_eq!(pt, x[1], "record R1 as hiss read it");
    t.push(c);
    let c = tsend(&mut tr, &x[2]);
    assert_eq!(p.recv(&c), x[2], "record I2 as the peer read it");
    t.push(c);
    let c = p.send(&x[3]);
    assert_eq!(trecv(&mut tr, &c), x[3], "record R2 as hiss read it");
    t.push(c);
    let h = tr.session_id().as_bytes().to_vec();
    assert_eq!(h, p.hash(), "handshake hash");
    t.push(h);
    tr
}

/// hiss is the responder: records I1, R1, I2, R2, then the hash.
pub fn fin_r<P: Protocol, F: Fin<P>>(
    mut f: F,
    inp: &Inputs,
    p: &mut dyn Peer,
    t: &mut Tr,
) -> Transport<P> {
    let x = &inp.transport;
    // The peer's I1 is taken first, but hiss writes R1 before it reads I1:
    // a pending responder sends through `PendingTransport::send` and only
    // then confirms. The peer still sees I1, then R1.
    let c0 = p.send(&x[0]);
    let c1 = f.send1(&x[1]);
    let (pt, mut tr) = f.recv1(&c0);
    assert_eq!(pt, x[0], "record I1 as hiss read it");
    t.push(c0);
    assert_eq!(p.recv(&c1), x[1], "record R1 as the peer read it");
    t.push(c1);
    let c = p.send(&x[2]);
    assert_eq!(trecv(&mut tr, &c), x[2], "record I2 as hiss read it");
    t.push(c);
    let c = tsend(&mut tr, &x[3]);
    assert_eq!(p.recv(&c), x[3], "record R2 as the peer read it");
    t.push(c);
    let h = tr.session_id().as_bytes().to_vec();
    assert_eq!(h, p.hash(), "handshake hash");
    t.push(h);
    tr
}

/// The wire names of the patterns [`pq_suite!`] can instantiate, in the
/// module names it takes.
pub const PATTERNS: &[(&str, &str)] = &[
    ("pq_n", "pqN"),
    ("pq_nn", "pqNN"),
    ("pq_nk", "pqNK"),
    ("pq_nx", "pqNX"),
    ("pq_kn", "pqKN"),
    ("pq_kk", "pqKK"),
    ("pq_kx", "pqKX"),
    ("pq_xn", "pqXN"),
    ("pq_xk", "pqXK"),
    ("pq_xx", "pqXX"),
    ("pq_in", "pqIN"),
    ("pq_ik", "pqIK"),
    ("pq_ix", "pqIX"),
    ("pq_ikpsk1", "pqIKpsk1"),
];

/// Instantiate the driver for one suite:
///
/// ```ignore
/// pq_suite!(mod a768, MlKem768, ChaChaPoly, Sha256, MlKem768PrivateKey,
///           sizes [3 5 16 1], patterns [pq_nn pq_xx pq_ikpsk1]);
/// ```
///
/// `sizes` are the payload lengths of handshake messages 1 to 4 (each at
/// least 1: `noise!` spells an empty payload by omitting it). The module
/// gets `NAME_SUFFIX` (`"MLKEM768_ChaChaPoly_SHA256"`-style is the caller's
/// business), and `initiator(name, inputs, peer)` / `responder(...)`, which
/// return the transcript and panic on any disagreement.
#[macro_export]
macro_rules! pq_suite {
    (mod $m:ident, $cu:ident, $ci:ident, $h:ident, $priv:ident,
     sizes [$a:tt $b:tt $c:tt $d:tt], patterns [$($p:ident)*]) => {
        pub mod $m {
            #[allow(unused_imports)]
            use super::pqnoise_common::*;
            #[allow(unused_imports)]
            use hiss::noise::{Claimed, PendingTransport, Transport, TransportRecv, TransportSend};
            use hiss::noise::{$ci, $cu, $h};
            use hiss::provider::{CryptoKeyProvider, EphemeralOnly};

            #[allow(dead_code)]
            type Priv = hiss::curve::mlkem::$priv;
            #[allow(dead_code)]
            type Pub = <$cu as hiss::curve::Curve>::PublicKey;
            type Prov = EphemeralOnly<Coins>;

            fn prov(inp: &Inputs) -> Prov {
                EphemeralOnly::new(inp.coins.clone())
            }
            /// The party's own static: drawn first from its coin stream.
            #[allow(dead_code)]
            fn own(p: &mut Prov) -> Priv {
                CryptoKeyProvider::<$cu>::generate_static_key(p).expect("static key from coins")
            }
            /// The peer's static public key, from its seed.
            #[allow(dead_code)]
            fn peer(inp: &Inputs) -> Pub {
                let seed = inp.peer_static_seed.as_ref().expect("peer static seed");
                Priv::from_seed(seed).expect("peer static from seed").public_key().clone()
            }
            #[allow(dead_code)]
            fn psk(inp: &Inputs) -> hiss::psk::Psk {
                hiss::psk::Psk::from_bytes(inp.psk.expect("psk"))
            }

            $( $crate::pq_pattern!($p, $cu, $ci, $h, [$a $b $c $d]); )*

            pub fn initiator(name: &str, inp: &Inputs, p: &mut dyn Peer) -> Tr {
                let mut t = Tr::new();
                $( if name == $p::NAME { $p::initiator(inp, p, &mut t); return t; } )*
                panic!("no driver for {name} in this suite")
            }
            pub fn responder(name: &str, inp: &Inputs, p: &mut dyn Peer) -> Tr {
                let mut t = Tr::new();
                $( if name == $p::NAME { $p::responder(inp, p, &mut t); return t; } )*
                panic!("no driver for {name} in this suite")
            }
            /// The wire names instantiated here.
            #[allow(dead_code)]
            pub const PATTERNS: &[&str] = &[$($p::NAME),*];
        }
    };
}

/// One pattern's driver: a `noise!` declaration and both roles. The
/// `Claimed` / plain annotations on each read and the `Transport` /
/// `PendingTransport` annotations on each completion are compile-time
/// assertions of `docs/pqnoise.md` § Patterns.
#[macro_export]
macro_rules! pq_pattern {
    (pq_n, $cu:ident, $ci:ident, $h:ident, [$a:tt $b:tt $c:tt $d:tt]) => {
        #[allow(non_snake_case)]
        pub mod pq_n {
            use super::*;
            pub const NAME: &str = "pqN";
            hiss::noise! { pub PqN as "pqN"<$cu, $ci, $h> { <- s ... -> skem [$a] } }

            /// One-way: hiss sends two records; the peer only receives.
            pub fn initiator(inp: &Inputs, p: &mut dyn Peer, t: &mut Tr) {
                let (m1, mut tx): (_, TransportSend<PqN>) =
                    PqN::initiator(prov(inp), &inp.prologue, peer(inp)).write_message_1(&inp.pla(1)).unwrap();
                put(p, inp, &m1, 1, t);
                for x in &inp.transport {
                    let mut b = vec![0u8; x.len() + 16];
                    let n = tx.encrypt(x, &mut b).unwrap();
                    b.truncate(n);
                    assert_eq!(&p.recv(&b), x, "one-way record as the peer read it");
                    t.push(b);
                }
                let h = tx.session_id().as_bytes().to_vec();
                assert_eq!(h, p.hash(), "handshake hash");
                t.push(h);
            }
            pub fn responder(inp: &Inputs, p: &mut dyn Peer, t: &mut Tr) {
                let mut pr = prov(inp);
                let s = own(&mut pr);
                let (p1, mut rx): ([u8; $a], TransportRecv<PqN>) =
                    PqN::responder(pr, &inp.prologue, s).unwrap().read_message_1(arr(&get(p, inp, 1, t))).unwrap();
                plain(p1, inp, 1);
                for x in &inp.transport {
                    let c = p.send(x);
                    let mut b = vec![0u8; c.len()];
                    let n = rx.decrypt(&c, &mut b).unwrap();
                    assert_eq!(&b[..n], &x[..], "one-way record as hiss read it");
                    t.push(c);
                }
                let h = rx.session_id().as_bytes().to_vec();
                assert_eq!(h, p.hash(), "handshake hash");
                t.push(h);
            }
        }
    };
    (pq_nn, $cu:ident, $ci:ident, $h:ident, [$a:tt $b:tt $c:tt $d:tt]) => {
        pub mod pq_nn {
            use super::*;
            pub const NAME: &str = "pqNN";
            hiss::noise! { pub PqNN as "pqNN"<$cu, $ci, $h> { -> e [$a] <- ekem [$b] } }
            pub fn initiator(inp: &Inputs, p: &mut dyn Peer, t: &mut Tr) {
                let (m1, hs) = PqNN::initiator(prov(inp), &inp.prologue).write_message_1(&inp.pla(1)).unwrap();
                put(p, inp, &m1, 1, t);
                let (p2, tr): ([u8; $b], Transport<PqNN>) = hs.read_message_2(arr(&get(p, inp, 2, t))).unwrap();
                plain(p2, inp, 2);
                assert!(tr.remote_static().is_none());
                fin_i(tr, inp, p, t);
            }
            pub fn responder(inp: &Inputs, p: &mut dyn Peer, t: &mut Tr) {
                let (p1, hs): ([u8; $a], _) = PqNN::responder(prov(inp), &inp.prologue).read_message_1(arr(&get(p, inp, 1, t))).unwrap();
                plain(p1, inp, 1);
                let (m2, tr): (_, Transport<PqNN>) = hs.write_message_2(&inp.pla(2)).unwrap();
                put(p, inp, &m2, 2, t);
                fin_r(tr, inp, p, t);
            }
        }
    };
    (pq_nk, $cu:ident, $ci:ident, $h:ident, [$a:tt $b:tt $c:tt $d:tt]) => {
        pub mod pq_nk {
            use super::*;
            pub const NAME: &str = "pqNK";
            hiss::noise! { pub PqNK as "pqNK"<$cu, $ci, $h> { <- s ... -> skem, e [$a] <- ekem [$b] } }
            pub fn initiator(inp: &Inputs, p: &mut dyn Peer, t: &mut Tr) {
                let (m1, hs) = PqNK::initiator(prov(inp), &inp.prologue, peer(inp)).write_message_1(&inp.pla(1)).unwrap();
                put(p, inp, &m1, 1, t);
                let (p2, tr): ([u8; $b], Transport<PqNK>) = hs.read_message_2(arr(&get(p, inp, 2, t))).unwrap();
                plain(p2, inp, 2);
                assert_eq!(tr.remote_static().unwrap().as_ref(), peer(inp).as_ref());
                fin_i(tr, inp, p, t);
            }
            pub fn responder(inp: &Inputs, p: &mut dyn Peer, t: &mut Tr) {
                let mut pr = prov(inp);
                let s = own(&mut pr);
                let (p1, hs): ([u8; $a], _) = PqNK::responder(pr, &inp.prologue, s).unwrap().read_message_1(arr(&get(p, inp, 1, t))).unwrap();
                plain(p1, inp, 1);
                let (m2, tr): (_, Transport<PqNK>) = hs.write_message_2(&inp.pla(2)).unwrap();
                put(p, inp, &m2, 2, t);
                fin_r(tr, inp, p, t);
            }
        }
    };
    (pq_nx, $cu:ident, $ci:ident, $h:ident, [$a:tt $b:tt $c:tt $d:tt]) => {
        pub mod pq_nx {
            use super::*;
            pub const NAME: &str = "pqNX";
            hiss::noise! { pub PqNX as "pqNX"<$cu, $ci, $h> { -> e [$a] <- ekem, s [$b] -> skem [$c] } }
            pub fn initiator(inp: &Inputs, p: &mut dyn Peer, t: &mut Tr) {
                let (m1, hs) = PqNX::initiator(prov(inp), &inp.prologue).write_message_1(&inp.pla(1)).unwrap();
                put(p, inp, &m1, 1, t);
                let (p2, hs): (Claimed<[u8; $b]>, _) = hs.read_message_2(arr(&get(p, inp, 2, t))).unwrap();
                let (m3, pend): (_, PendingTransport<PqNX>) = hs.write_message_3(&inp.pla(3)).unwrap();
                put(p, inp, &m3, 3, t);
                let tr = fin_i(pend, inp, p, t);
                vouched(&tr, p2, inp, 2);
            }
            pub fn responder(inp: &Inputs, p: &mut dyn Peer, t: &mut Tr) {
                let mut pr = prov(inp);
                let s = own(&mut pr);
                let (p1, hs): ([u8; $a], _) = PqNX::responder(pr, &inp.prologue).read_message_1(arr(&get(p, inp, 1, t))).unwrap();
                plain(p1, inp, 1);
                let (m2, hs) = hs.write_message_2(s, &inp.pla(2)).unwrap();
                put(p, inp, &m2, 2, t);
                let (p3, tr): ([u8; $c], Transport<PqNX>) = hs.read_message_3(arr(&get(p, inp, 3, t))).unwrap();
                plain(p3, inp, 3);
                fin_r(tr, inp, p, t);
            }
        }
    };
    (pq_kn, $cu:ident, $ci:ident, $h:ident, [$a:tt $b:tt $c:tt $d:tt]) => {
        pub mod pq_kn {
            use super::*;
            pub const NAME: &str = "pqKN";
            hiss::noise! { pub PqKN as "pqKN"<$cu, $ci, $h> { -> s ... -> e [$a] <- ekem, skem [$b] } }
            pub fn initiator(inp: &Inputs, p: &mut dyn Peer, t: &mut Tr) {
                let mut pr = prov(inp);
                let s = own(&mut pr);
                let (m1, hs) = PqKN::initiator(pr, &inp.prologue, s).unwrap().write_message_1(&inp.pla(1)).unwrap();
                put(p, inp, &m1, 1, t);
                let (p2, tr): ([u8; $b], Transport<PqKN>) = hs.read_message_2(arr(&get(p, inp, 2, t))).unwrap();
                plain(p2, inp, 2);
                fin_i(tr, inp, p, t);
            }
            pub fn responder(inp: &Inputs, p: &mut dyn Peer, t: &mut Tr) {
                let (p1, hs): (Claimed<[u8; $a]>, _) = PqKN::responder(prov(inp), &inp.prologue, peer(inp)).read_message_1(arr(&get(p, inp, 1, t))).unwrap();
                let (m2, pend): (_, PendingTransport<PqKN>) = hs.write_message_2(&inp.pla(2)).unwrap();
                put(p, inp, &m2, 2, t);
                let tr = fin_r(pend, inp, p, t);
                vouched(&tr, p1, inp, 1);
            }
        }
    };
    (pq_kk, $cu:ident, $ci:ident, $h:ident, [$a:tt $b:tt $c:tt $d:tt]) => {
        pub mod pq_kk {
            use super::*;
            pub const NAME: &str = "pqKK";
            hiss::noise! { pub PqKK as "pqKK"<$cu, $ci, $h> { -> s <- s ... -> skem, e [$a] <- ekem, skem [$b] } }
            pub fn initiator(inp: &Inputs, p: &mut dyn Peer, t: &mut Tr) {
                let mut pr = prov(inp);
                let s = own(&mut pr);
                let (m1, hs) = PqKK::initiator(pr, &inp.prologue, s, peer(inp)).unwrap().write_message_1(&inp.pla(1)).unwrap();
                put(p, inp, &m1, 1, t);
                let (p2, tr): ([u8; $b], Transport<PqKK>) = hs.read_message_2(arr(&get(p, inp, 2, t))).unwrap();
                plain(p2, inp, 2);
                fin_i(tr, inp, p, t);
            }
            pub fn responder(inp: &Inputs, p: &mut dyn Peer, t: &mut Tr) {
                let mut pr = prov(inp);
                let s = own(&mut pr);
                let (p1, hs): (Claimed<[u8; $a]>, _) = PqKK::responder(pr, &inp.prologue, peer(inp), s).unwrap().read_message_1(arr(&get(p, inp, 1, t))).unwrap();
                let (m2, pend): (_, PendingTransport<PqKK>) = hs.write_message_2(&inp.pla(2)).unwrap();
                put(p, inp, &m2, 2, t);
                let tr = fin_r(pend, inp, p, t);
                vouched(&tr, p1, inp, 1);
            }
        }
    };
    (pq_kx, $cu:ident, $ci:ident, $h:ident, [$a:tt $b:tt $c:tt $d:tt]) => {
        pub mod pq_kx {
            use super::*;
            pub const NAME: &str = "pqKX";
            hiss::noise! { pub PqKX as "pqKX"<$cu, $ci, $h> { -> s ... -> e [$a] <- ekem, skem, s [$b] -> skem [$c] } }
            pub fn initiator(inp: &Inputs, p: &mut dyn Peer, t: &mut Tr) {
                let mut pr = prov(inp);
                let s = own(&mut pr);
                let (m1, hs) = PqKX::initiator(pr, &inp.prologue, s).unwrap().write_message_1(&inp.pla(1)).unwrap();
                put(p, inp, &m1, 1, t);
                let (p2, hs): (Claimed<[u8; $b]>, _) = hs.read_message_2(arr(&get(p, inp, 2, t))).unwrap();
                let (m3, pend): (_, PendingTransport<PqKX>) = hs.write_message_3(&inp.pla(3)).unwrap();
                put(p, inp, &m3, 3, t);
                let tr = fin_i(pend, inp, p, t);
                vouched(&tr, p2, inp, 2);
            }
            pub fn responder(inp: &Inputs, p: &mut dyn Peer, t: &mut Tr) {
                let mut pr = prov(inp);
                let s = own(&mut pr);
                let (p1, hs): (Claimed<[u8; $a]>, _) = PqKX::responder(pr, &inp.prologue, peer(inp)).read_message_1(arr(&get(p, inp, 1, t))).unwrap();
                let (m2, hs) = hs.write_message_2(s, &inp.pla(2)).unwrap();
                put(p, inp, &m2, 2, t);
                let (p3, tr): ([u8; $c], Transport<PqKX>) = hs.read_message_3(arr(&get(p, inp, 3, t))).unwrap();
                plain(p3, inp, 3);
                assert_eq!(tr.remote_static().unwrap().as_ref(), peer(inp).as_ref());
                let tr = fin_r(tr, inp, p, t);
                vouched(&tr, p1, inp, 1);
            }
        }
    };
    (pq_xn, $cu:ident, $ci:ident, $h:ident, [$a:tt $b:tt $c:tt $d:tt]) => {
        pub mod pq_xn {
            use super::*;
            pub const NAME: &str = "pqXN";
            hiss::noise! { pub PqXN as "pqXN"<$cu, $ci, $h> { -> e [$a] <- ekem [$b] -> s [$c] <- skem [$d] } }
            pub fn initiator(inp: &Inputs, p: &mut dyn Peer, t: &mut Tr) {
                let mut pr = prov(inp);
                let s = own(&mut pr);
                let (m1, hs) = PqXN::initiator(pr, &inp.prologue).write_message_1(&inp.pla(1)).unwrap();
                put(p, inp, &m1, 1, t);
                let (p2, hs): ([u8; $b], _) = hs.read_message_2(arr(&get(p, inp, 2, t))).unwrap();
                plain(p2, inp, 2);
                let (m3, hs) = hs.write_message_3(s, &inp.pla(3)).unwrap();
                put(p, inp, &m3, 3, t);
                let (p4, tr): ([u8; $d], Transport<PqXN>) = hs.read_message_4(arr(&get(p, inp, 4, t))).unwrap();
                plain(p4, inp, 4);
                fin_i(tr, inp, p, t);
            }
            pub fn responder(inp: &Inputs, p: &mut dyn Peer, t: &mut Tr) {
                let (p1, hs): ([u8; $a], _) = PqXN::responder(prov(inp), &inp.prologue).read_message_1(arr(&get(p, inp, 1, t))).unwrap();
                plain(p1, inp, 1);
                let (m2, hs) = hs.write_message_2(&inp.pla(2)).unwrap();
                put(p, inp, &m2, 2, t);
                let (p3, hs): (Claimed<[u8; $c]>, _) = hs.read_message_3(arr(&get(p, inp, 3, t))).unwrap();
                let (m4, pend): (_, PendingTransport<PqXN>) = hs.write_message_4(&inp.pla(4)).unwrap();
                put(p, inp, &m4, 4, t);
                let tr = fin_r(pend, inp, p, t);
                vouched(&tr, p3, inp, 3);
            }
        }
    };
    (pq_xk, $cu:ident, $ci:ident, $h:ident, [$a:tt $b:tt $c:tt $d:tt]) => {
        pub mod pq_xk {
            use super::*;
            pub const NAME: &str = "pqXK";
            hiss::noise! { pub PqXK as "pqXK"<$cu, $ci, $h> { <- s ... -> skem, e [$a] <- ekem [$b] -> s [$c] <- skem [$d] } }
            pub fn initiator(inp: &Inputs, p: &mut dyn Peer, t: &mut Tr) {
                let mut pr = prov(inp);
                let s = own(&mut pr);
                let (m1, hs) = PqXK::initiator(pr, &inp.prologue, peer(inp)).write_message_1(&inp.pla(1)).unwrap();
                put(p, inp, &m1, 1, t);
                let (p2, hs): ([u8; $b], _) = hs.read_message_2(arr(&get(p, inp, 2, t))).unwrap();
                plain(p2, inp, 2);
                assert_eq!(hs.remote_static().as_ref(), peer(inp).as_ref());
                let (m3, hs) = hs.write_message_3(s, &inp.pla(3)).unwrap();
                put(p, inp, &m3, 3, t);
                let (p4, tr): ([u8; $d], Transport<PqXK>) = hs.read_message_4(arr(&get(p, inp, 4, t))).unwrap();
                plain(p4, inp, 4);
                fin_i(tr, inp, p, t);
            }
            pub fn responder(inp: &Inputs, p: &mut dyn Peer, t: &mut Tr) {
                let mut pr = prov(inp);
                let s = own(&mut pr);
                let (p1, hs): ([u8; $a], _) = PqXK::responder(pr, &inp.prologue, s).unwrap().read_message_1(arr(&get(p, inp, 1, t))).unwrap();
                plain(p1, inp, 1);
                let (m2, hs) = hs.write_message_2(&inp.pla(2)).unwrap();
                put(p, inp, &m2, 2, t);
                let (p3, hs): (Claimed<[u8; $c]>, _) = hs.read_message_3(arr(&get(p, inp, 3, t))).unwrap();
                let (m4, pend): (_, PendingTransport<PqXK>) = hs.write_message_4(&inp.pla(4)).unwrap();
                put(p, inp, &m4, 4, t);
                let tr = fin_r(pend, inp, p, t);
                vouched(&tr, p3, inp, 3);
            }
        }
    };
    (pq_xx, $cu:ident, $ci:ident, $h:ident, [$a:tt $b:tt $c:tt $d:tt]) => {
        pub mod pq_xx {
            use super::*;
            pub const NAME: &str = "pqXX";
            hiss::noise! { pub PqXX as "pqXX"<$cu, $ci, $h> { -> e [$a] <- ekem, s [$b] -> skem, s [$c] <- skem [$d] } }
            pub fn initiator(inp: &Inputs, p: &mut dyn Peer, t: &mut Tr) {
                let mut pr = prov(inp);
                let s = own(&mut pr);
                let (m1, hs) = PqXX::initiator(pr, &inp.prologue).write_message_1(&inp.pla(1)).unwrap();
                put(p, inp, &m1, 1, t);
                let (p2, hs): (Claimed<[u8; $b]>, _) = hs.read_message_2(arr(&get(p, inp, 2, t))).unwrap();
                let (m3, hs) = hs.write_message_3(s, &inp.pla(3)).unwrap();
                put(p, inp, &m3, 3, t);
                let (p4, tr): ([u8; $d], Transport<PqXX>) = hs.read_message_4(arr(&get(p, inp, 4, t))).unwrap();
                plain(p4, inp, 4);
                let tr = fin_i(tr, inp, p, t);
                vouched(&tr, p2, inp, 2);
            }
            pub fn responder(inp: &Inputs, p: &mut dyn Peer, t: &mut Tr) {
                let mut pr = prov(inp);
                let s = own(&mut pr);
                let (p1, hs): ([u8; $a], _) = PqXX::responder(pr, &inp.prologue).read_message_1(arr(&get(p, inp, 1, t))).unwrap();
                plain(p1, inp, 1);
                let (m2, hs) = hs.write_message_2(s, &inp.pla(2)).unwrap();
                put(p, inp, &m2, 2, t);
                let (p3, hs): (Claimed<[u8; $c]>, _) = hs.read_message_3(arr(&get(p, inp, 3, t))).unwrap();
                let (m4, pend): (_, PendingTransport<PqXX>) = hs.write_message_4(&inp.pla(4)).unwrap();
                put(p, inp, &m4, 4, t);
                let tr = fin_r(pend, inp, p, t);
                vouched(&tr, p3, inp, 3);
            }
        }
    };
    (pq_in, $cu:ident, $ci:ident, $h:ident, [$a:tt $b:tt $c:tt $d:tt]) => {
        pub mod pq_in {
            use super::*;
            pub const NAME: &str = "pqIN";
            hiss::noise! { pub PqIN as "pqIN"<$cu, $ci, $h> { -> e, s [$a] <- ekem, skem [$b] } }
            pub fn initiator(inp: &Inputs, p: &mut dyn Peer, t: &mut Tr) {
                let mut pr = prov(inp);
                let s = own(&mut pr);
                let (m1, hs) = PqIN::initiator(pr, &inp.prologue).write_message_1(s, &inp.pla(1)).unwrap();
                put(p, inp, &m1, 1, t);
                let (p2, tr): ([u8; $b], Transport<PqIN>) = hs.read_message_2(arr(&get(p, inp, 2, t))).unwrap();
                plain(p2, inp, 2);
                fin_i(tr, inp, p, t);
            }
            pub fn responder(inp: &Inputs, p: &mut dyn Peer, t: &mut Tr) {
                let (p1, hs): (Claimed<[u8; $a]>, _) = PqIN::responder(prov(inp), &inp.prologue).read_message_1(arr(&get(p, inp, 1, t))).unwrap();
                let (m2, pend): (_, PendingTransport<PqIN>) = hs.write_message_2(&inp.pla(2)).unwrap();
                put(p, inp, &m2, 2, t);
                let tr = fin_r(pend, inp, p, t);
                vouched(&tr, p1, inp, 1);
            }
        }
    };
    (pq_ik, $cu:ident, $ci:ident, $h:ident, [$a:tt $b:tt $c:tt $d:tt]) => {
        pub mod pq_ik {
            use super::*;
            pub const NAME: &str = "pqIK";
            hiss::noise! { pub PqIK as "pqIK"<$cu, $ci, $h> { <- s ... -> skem, e, s [$a] <- ekem, skem [$b] } }
            pub fn initiator(inp: &Inputs, p: &mut dyn Peer, t: &mut Tr) {
                let mut pr = prov(inp);
                let s = own(&mut pr);
                let (m1, hs) = PqIK::initiator(pr, &inp.prologue, peer(inp)).write_message_1(s, &inp.pla(1)).unwrap();
                put(p, inp, &m1, 1, t);
                let (p2, tr): ([u8; $b], Transport<PqIK>) = hs.read_message_2(arr(&get(p, inp, 2, t))).unwrap();
                plain(p2, inp, 2);
                fin_i(tr, inp, p, t);
            }
            pub fn responder(inp: &Inputs, p: &mut dyn Peer, t: &mut Tr) {
                let mut pr = prov(inp);
                let s = own(&mut pr);
                let rsp = PqIK::responder(pr, &inp.prologue, s).unwrap();
                let m1 = get(p, inp, 1, t);
                let (p1, hs): (Claimed<[u8; $a]>, _) = if staged_arm() {
                    let (claimed, mid) = rsp.read_message_1_intro(arr(&m1)).unwrap();
                    assert_eq!(claimed.unverified(), mid.claimed_static().into_unverified());
                    assert_eq!(claimed.unverified(), &peer(inp), "intro reveals the initiator's static");
                    mid.complete().unwrap()
                } else {
                    rsp.read_message_1(arr(&m1)).unwrap()
                };
                let (m2, pend): (_, PendingTransport<PqIK>) = hs.write_message_2(&inp.pla(2)).unwrap();
                put(p, inp, &m2, 2, t);
                let tr = fin_r(pend, inp, p, t);
                vouched(&tr, p1, inp, 1);
            }
        }
    };
    (pq_ix, $cu:ident, $ci:ident, $h:ident, [$a:tt $b:tt $c:tt $d:tt]) => {
        pub mod pq_ix {
            use super::*;
            pub const NAME: &str = "pqIX";
            hiss::noise! { pub PqIX as "pqIX"<$cu, $ci, $h> { -> e, s [$a] <- ekem, skem, s [$b] -> skem [$c] } }
            pub fn initiator(inp: &Inputs, p: &mut dyn Peer, t: &mut Tr) {
                let mut pr = prov(inp);
                let s = own(&mut pr);
                let (m1, hs) = PqIX::initiator(pr, &inp.prologue).write_message_1(s, &inp.pla(1)).unwrap();
                put(p, inp, &m1, 1, t);
                let (p2, hs): (Claimed<[u8; $b]>, _) = hs.read_message_2(arr(&get(p, inp, 2, t))).unwrap();
                let (m3, pend): (_, PendingTransport<PqIX>) = hs.write_message_3(&inp.pla(3)).unwrap();
                put(p, inp, &m3, 3, t);
                let tr = fin_i(pend, inp, p, t);
                vouched(&tr, p2, inp, 2);
            }
            pub fn responder(inp: &Inputs, p: &mut dyn Peer, t: &mut Tr) {
                let mut pr = prov(inp);
                let s = own(&mut pr);
                let (p1, hs): (Claimed<[u8; $a]>, _) = PqIX::responder(pr, &inp.prologue).read_message_1(arr(&get(p, inp, 1, t))).unwrap();
                let (m2, hs) = hs.write_message_2(s, &inp.pla(2)).unwrap();
                put(p, inp, &m2, 2, t);
                let (p3, tr): ([u8; $c], Transport<PqIX>) = hs.read_message_3(arr(&get(p, inp, 3, t))).unwrap();
                plain(p3, inp, 3);
                let tr = fin_r(tr, inp, p, t);
                vouched(&tr, p1, inp, 1);
            }
        }
    };
    (pq_ikpsk1, $cu:ident, $ci:ident, $h:ident, [$a:tt $b:tt $c:tt $d:tt]) => {
        pub mod pq_ikpsk1 {
            use super::*;
            pub const NAME: &str = "pqIKpsk1";
            hiss::noise! { pub PqIKpsk1 as "pqIKpsk1"<$cu, $ci, $h> { <- s ... -> skem, e, s, psk [$a] <- ekem, skem [$b] } }
            pub fn initiator(inp: &Inputs, p: &mut dyn Peer, t: &mut Tr) {
                let mut pr = prov(inp);
                let s = own(&mut pr);
                let (m1, hs) = PqIKpsk1::initiator(pr, &inp.prologue, peer(inp)).write_message_1(s, &psk(inp), &inp.pla(1)).unwrap();
                put(p, inp, &m1, 1, t);
                let (p2, tr): ([u8; $b], Transport<PqIKpsk1>) = hs.read_message_2(arr(&get(p, inp, 2, t))).unwrap();
                plain(p2, inp, 2);
                fin_i(tr, inp, p, t);
            }
            pub fn responder(inp: &Inputs, p: &mut dyn Peer, t: &mut Tr) {
                let mut pr = prov(inp);
                let s = own(&mut pr);
                let rsp = PqIKpsk1::responder(pr, &inp.prologue, s).unwrap();
                let m1 = get(p, inp, 1, t);
                let (p1, hs): (Claimed<[u8; $a]>, _) = if staged_arm() {
                    let (claimed, mid) = rsp.read_message_1_intro(arr(&m1)).unwrap();
                    assert_eq!(claimed.unverified(), mid.claimed_static().into_unverified());
                    assert_eq!(claimed.unverified(), &peer(inp), "intro reveals the initiator's static");
                    mid.complete(&psk(inp)).unwrap()
                } else {
                    rsp.read_message_1(arr(&m1), &psk(inp)).unwrap()
                };
                let (m2, pend): (_, PendingTransport<PqIKpsk1>) = hs.write_message_2(&inp.pla(2)).unwrap();
                put(p, inp, &m2, 2, t);
                let tr = fin_r(pend, inp, p, t);
                vouched(&tr, p1, inp, 1);
            }
        }
    };
}
