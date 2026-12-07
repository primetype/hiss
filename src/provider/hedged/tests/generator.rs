//! The generator on its own: the derivation, the block rules, a failing
//! source, the counter, the seed, and what is wiped.

use std::collections::VecDeque;
use std::convert::Infallible;
use std::fmt;
use std::sync::{Arc, Mutex};

use rand::rngs::StdRng;
use rand::{SeedableRng, TryCryptoRng, TryRng};
use serde::Deserialize;

use super::super::{
    Hedged, HedgedKem, HedgedSeed, HedgedSeedError, LockedCounter, Register, bind_step,
    hkdf_first_block,
};
use crate::curve::Curve;
use crate::curve::mlkem::MlKem1024PrivateKey;
use crate::noise::MlKem1024;
use crate::provider::{CryptoKeyProvider, EphemeralOnly, KemProvider};
use crate::zeroize::wipe_log;

// ── Sources ─────────────────────────────────────────────────────

/// Returns scripted 32-byte reads, in order.
struct Script(VecDeque<[u8; 32]>);

impl Script {
    fn of(reads: &[[u8; 32]]) -> Self {
        Self(reads.iter().copied().collect())
    }
}

impl TryRng for Script {
    type Error = Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        unreachable!("the generator reads its source with try_fill_bytes only")
    }
    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        unreachable!("the generator reads its source with try_fill_bytes only")
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        let read = self.0.pop_front().expect("script exhausted");
        dst.copy_from_slice(&read);
        Ok(())
    }
}

impl TryCryptoRng for Script {}

/// The same bytes at every read, and a count of the bytes read.
struct Stuck {
    read: Arc<Mutex<Vec<usize>>>,
}

impl Stuck {
    fn new() -> Self {
        Self {
            read: Arc::default(),
        }
    }
}

impl TryRng for Stuck {
    type Error = Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        unreachable!("the generator reads its source with try_fill_bytes only")
    }
    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        unreachable!("the generator reads its source with try_fill_bytes only")
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        self.read.lock().unwrap().push(dst.len());
        dst.fill(0xEE);
        Ok(())
    }
}

impl TryCryptoRng for Stuck {}

#[derive(Debug, PartialEq, Eq)]
struct Dry;

impl fmt::Display for Dry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("entropy source failed")
    }
}

impl std::error::Error for Dry {}

/// Succeeds for `ok` reads, then fails, or panics if `panics` is set.
struct Failing {
    ok: u32,
    panics: bool,
}

impl TryRng for Failing {
    type Error = Dry;
    fn try_next_u32(&mut self) -> Result<u32, Dry> {
        unreachable!("the generator reads its source with try_fill_bytes only")
    }
    fn try_next_u64(&mut self) -> Result<u64, Dry> {
        unreachable!("the generator reads its source with try_fill_bytes only")
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Dry> {
        if self.ok == 0 {
            assert!(!self.panics, "entropy source failed");
            return Err(Dry);
        }
        self.ok -= 1;
        dst.fill(0xEE);
        Ok(())
    }
}

impl TryCryptoRng for Failing {}

fn seed(byte: u8) -> HedgedSeed {
    HedgedSeed::from_bytes(&[byte; 32]).unwrap()
}

/// `n` blocks of 32 bytes from `g`.
fn blocks<E: TryCryptoRng>(g: &mut Hedged<E>, n: usize) -> Vec<[u8; 32]>
where
    E::Error: fmt::Debug,
{
    (0..n)
        .map(|_| {
            let mut b = [0u8; 32];
            g.try_fill_bytes(&mut b).unwrap();
            b
        })
        .collect()
}

fn hex32(s: &str) -> [u8; 32] {
    hex::decode(s).unwrap().try_into().unwrap()
}

fn hex64(s: &str) -> [u8; 64] {
    hex::decode(s).unwrap().try_into().unwrap()
}

// ── The derivation ──────────────────────────────────────────────

/// One block through the generator, with the register armed as a wrapped
/// call would arm it: `purpose`, `binding`, and `offset` bytes already
/// drawn during the call.
fn armed_block(
    seed_byte: u8,
    x: [u8; 32],
    n: u64,
    context: Option<&[u8]>,
    purpose: u8,
    binding: [u8; 64],
    offset: u64,
) -> [u8; 32] {
    let mut g = Hedged::new(&seed(seed_byte), Script::of(&[x])).counting_from(n);
    if let Some(c) = context {
        g = g.with_context(c);
    }
    if purpose != 0 {
        g.link = Some(Arc::new(Mutex::new(Register {
            armed: Some((purpose, binding)),
            drawn: offset,
            overrun: false,
        })));
    }
    blocks(&mut g, 1)[0]
}

/// A recipient key of the right length for each parameter set, as bytes.
fn key_bytes(len: usize) -> Vec<u8> {
    (0..len).map(|i| u8::try_from(i % 251).unwrap()).collect()
}

/// The derivation of every block and every step of the binding chain, byte
/// for byte. The values come from this implementation and were checked
/// once by a computation that does not use cryptoxide, with Python's
/// `hmac` and `hashlib`:
///
/// ```text
/// def ctx(c):  return sha512(b"hiss/hedged/v1/context" + c)
/// def bind(prev, purpose, name, key):
///     return sha512(b"hiss/hedged/v1/bind" + prev + bytes([purpose])
///                   + bytes([len(name)]) + name + len(key).to_bytes(4, "big") + key)
/// def block(seed, x, purpose, n, offset, context, binding):
///     prk = hmac(seed, x, sha512)
///     info = (b"hiss/hedged/v1" + bytes([purpose]) + n.to_bytes(8, "big")
///             + offset.to_bytes(4, "big") + context + binding)
///     return hmac(prk, info + b"\x01", sha512)[:32]
/// ```
///
/// with 64 zero bytes for no context and for the binding of an unbound
/// block, and `bytes(i % 251 for i in range(len))` for each recipient key.
#[test]
fn derivation_vectors() {
    let zeros = [0u8; 64];
    let (k768, k1024) = (key_bytes(1184), key_bytes(1568));

    // Each step of the binding chain, for each purpose over both parameter sets.
    let chain: [(&str, u8, &[u8], &str); 6] = [
        (
            "MLKEM768",
            1,
            &k768,
            "d7bc67afa10a6b51d558e06e1520636aec65423b1ee87ca2fbf199056790f51d34e59c7a7d5fc60760ed5a283772977e3a0160adcb0e39d29b905e6658b722e0",
        ),
        (
            "MLKEM768",
            2,
            &[],
            "f781d9d5c0081cffff7e1516c775776ff05e661d7c65161a4096d6da20ffb1813f8fdfe99a8fd83b2dfc577cbe8befcafdbec2df617647eeb49bf08ddca4e59b",
        ),
        (
            "MLKEM768",
            3,
            &[],
            "542e65fde242cc4af17a5e832689de972072df9f1227dc9c1969d6b475e3637b758c66455f61cf26e7b869f91170e24785a8edf2ff9f77e8c6683c85f644f288",
        ),
        (
            "MLKEM1024",
            1,
            &k1024,
            "31bdd63b1b43e07bf25b79eb87840f26070d735dee9d456a74d5644f5cd7d39ec3bad2c0401035a570ee52fcff2d6f6b4fad19e2bc54ccb31b33febc0fa6a635",
        ),
        (
            "MLKEM1024",
            2,
            &[],
            "abe3db5cbf9c68b1adcc08a744fd97982cf5da190ca5cd878d23f640775e067f9d72017ae3f2bdb687501b7702d694c0764faa47ce3f8ea94b3b559c05d89017",
        ),
        (
            "MLKEM1024",
            3,
            &[],
            "c167c52119016caf444f2641308215ba96fbd124483a8240101fd76a8d40a224bed252baefcb4b550ea1125f3ba0d30b8ce3447609461d5129dfde0210c75138",
        ),
    ];
    for (name, purpose, key, want) in chain {
        assert_eq!(
            bind_step(&zeros, purpose, name, key),
            hex64(want),
            "{name}, purpose {purpose}"
        );
    }
    assert_eq!(<MlKem1024 as Curve>::NAME, "MLKEM1024");
    assert_eq!(<crate::noise::MlKem768 as Curve>::NAME, "MLKEM768");
    // Three steps, each including the one before.
    let b1 = bind_step(&zeros, 2, "MLKEM1024", &[]);
    let b2 = bind_step(&b1, 1, "MLKEM1024", &k1024);
    assert_eq!(
        bind_step(&b2, 3, "MLKEM1024", &[]),
        hex64(
            "046c0aef22d8bd8955914859bdf809654b750e1305bdc8659f8ecc5553cb6e39150011304f8a2fa9e448b27e5bca18c2d3b2496d81a898cdbf883bbc79240862"
        )
    );

    // Blocks: every purpose, a zero and a non-zero offset, with and
    // without a context, unbound and bound, the counter at its extremes.
    /// The seed, the 32 bytes read from the source, the counter, the
    /// context, the purpose, the binding, the offset, and the expected block.
    type Row<'a> = (
        [u8; 32],
        [u8; 32],
        u64,
        Option<&'a [u8]>,
        u8,
        [u8; 64],
        u64,
        &'a str,
    );
    let rows: [Row<'_>; 6] = [
        (
            [9; 32],
            [0xab; 32],
            5,
            Some(b"ctx"),
            0,
            zeros,
            0,
            "19ad33fd176f14602411853a408586da6c5414b9a5f502f0c377d1bedaba340e",
        ),
        (
            [9; 32],
            [0xab; 32],
            0,
            None,
            0,
            zeros,
            0,
            "2206835d57c159076389d59f021033c2582a565b847603e9d85ff9adb6ed45de",
        ),
        (
            [0x11; 32],
            [0x22; 32],
            7,
            None,
            1,
            bind_step(&zeros, 1, "MLKEM1024", &k1024),
            0,
            "660b3d852726d8b2091c2dcd793fe3a07335c60f518efe4e88f0c4b6a5b4a8dd",
        ),
        (
            [0x33; 32],
            [0x44; 32],
            (1 << 40) + 3,
            Some(b"label"),
            2,
            bind_step(&zeros, 2, "MLKEM768", &[]),
            32,
            "b9f21379f0c456bcb2bb667dec09d8251e0156a0391506e24fb876dda838227e",
        ),
        (
            [0x55; 32],
            [0x66; 32],
            u64::MAX,
            None,
            3,
            bind_step(&zeros, 3, "MLKEM1024", &[]),
            0,
            "ec8ac0091b0f3fe8f498a66fd7970e08a4e2a96eaa2fb4e0188215e57f231bbd",
        ),
        (
            [0x77; 32],
            [0x88; 32],
            9,
            Some(b""),
            1,
            bind_step(&zeros, 1, "MLKEM768", &k768),
            u64::from(u32::MAX),
            "311a4dbb13d25f7fc8e414d7418a51a7634adb9edb98398e743cd0b1e47ab69c",
        ),
    ];
    for (i, (s, x, n, context, purpose, binding, offset, want)) in rows.into_iter().enumerate() {
        assert_eq!(
            armed_block(s[0], x, n, context, purpose, binding, offset),
            hex32(want),
            "row {i}"
        );
    }

    // Through the wrapper: an ephemeral key (`d` then `z`), then an
    // encapsulation to a fixed key, the counter from 7, no context. The
    // recipient key is the public key of `MlKem1024PrivateKey::generate`
    // over `StdRng::seed_from_u64(12)`.
    let log = Arc::new(Mutex::new(Vec::new()));
    let hedged =
        Hedged::new(&seed(9), Script::of(&[[0xc0; 32], [0xc1; 32], [0xc2; 32]])).counting_from(7);
    let coins = Arc::clone(&log);
    let mut p = HedgedKem::new(hedged, move |h| {
        EphemeralOnly::new(Logged {
            inner: h,
            log: coins,
        })
    });
    let _e = CryptoKeyProvider::<MlKem1024>::generate_ephemeral_key(&mut p).unwrap();
    let peer = MlKem1024PrivateKey::generate(StdRng::seed_from_u64(12))
        .unwrap()
        .public_key()
        .clone();
    let _ = KemProvider::<MlKem1024>::encapsulate(&mut p, &peer).unwrap();
    let drawn = log.lock().unwrap().clone();
    assert_eq!(drawn.len(), 3);
    assert_eq!(
        drawn[0],
        hex32("2e0390220f6b8b81c7424286ef088a02da228d3f9a292c26db8a652dcb89820a"),
        "d"
    );
    assert_eq!(
        drawn[1],
        hex32("78627dca7d1b55e971a9e8d881ee36cf0c004135c411ccd0ec7f6b5822580e72"),
        "z"
    );
    assert_eq!(
        drawn[2],
        hex32("c1b3bf300e534f368bcf5102b434a055cd7c828abefe5c2f6e01c24975121260"),
        "m"
    );
}

/// A static key generated through the wrapper is drawn under purpose 3,
/// its binding the first step of the chain: `d` at offset 0, then `z` at
/// offset 32.
#[test]
fn static_key_blocks_carry_the_static_purpose() {
    let (x0, x1) = ([0xd0; 32], [0xd1; 32]);
    let hedged = Hedged::new(&seed(9), Script::of(&[x0, x1])).counting_from(0);
    let mut p = HedgedKem::new(hedged, EphemeralOnly::new);
    let key = CryptoKeyProvider::<MlKem1024>::generate_static_key(&mut p).unwrap();
    let binding = bind_step(&[0u8; 64], 3, "MLKEM1024", &[]);
    assert_eq!(
        key.to_seed()[..32],
        armed_block(9, x0, 0, None, 3, binding, 0),
        "d"
    );
    assert_eq!(
        key.to_seed()[32..],
        armed_block(9, x1, 1, None, 3, binding, 32),
        "z"
    );
}

/// Logs every 32-byte fill a provider makes of its generator.
struct Logged<G> {
    inner: G,
    log: Arc<Mutex<Vec<[u8; 32]>>>,
}

impl<G: TryRng> TryRng for Logged<G> {
    type Error = G::Error;
    fn try_next_u32(&mut self) -> Result<u32, G::Error> {
        self.inner.try_next_u32()
    }
    fn try_next_u64(&mut self) -> Result<u64, G::Error> {
        self.inner.try_next_u64()
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), G::Error> {
        self.inner.try_fill_bytes(dst)?;
        self.log
            .lock()
            .unwrap()
            .push(dst.try_into().expect("32-byte fills"));
        Ok(())
    }
}

impl<G: TryCryptoRng> TryCryptoRng for Logged<G> {}

/// Under `tests/vectors/`, in the repository only: see [`crate::test_vectors`].
const HKDF_VECTORS: &str = "wycheproof/hkdf_sha512_test.json";

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct HkdfFile {
    number_of_tests: usize,
    test_groups: Vec<HkdfGroup>,
}

#[derive(Deserialize)]
struct HkdfGroup {
    tests: Vec<HkdfCase>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct HkdfCase {
    tc_id: u32,
    ikm: String,
    salt: String,
    info: String,
    size: usize,
    okm: String,
    result: String,
}

/// The two-HMAC core against Project Wycheproof's HKDF-SHA-512 vectors:
/// the 72 whose output is at most 64 bytes, the first output block. The
/// count is asserted, so that a refreshed file cannot shrink the subset
/// unnoticed.
#[test]
fn hkdf_core_matches_reference() {
    let Some(json) = crate::test_vectors::read_to_string(HKDF_VECTORS) else {
        return;
    };
    let file: HkdfFile = serde_json::from_str(&json).expect("valid wycheproof json");
    let mut total = 0;
    let mut run = 0;
    for case in file.test_groups.iter().flat_map(|g| &g.tests) {
        total += 1;
        if case.size > 64 {
            continue;
        }
        assert_eq!(case.result, "valid", "tc{}", case.tc_id);
        let (ikm, salt, info) = (
            hex::decode(&case.ikm).unwrap(),
            hex::decode(&case.salt).unwrap(),
            hex::decode(&case.info).unwrap(),
        );
        let mut okm = [0u8; 64];
        hkdf_first_block(&salt, &ikm, &[&info], &mut okm);
        assert_eq!(hex::encode(&okm[..case.size]), case.okm, "tc{}", case.tc_id);
        // `info` in parts is the same as `info` whole.
        let (a, b) = info.split_at(info.len() / 2);
        let mut split = [0u8; 64];
        hkdf_first_block(&salt, &ikm, &[a, b], &mut split);
        assert_eq!(split, okm, "tc{}", case.tc_id);
        run += 1;
    }
    assert_eq!(total, file.number_of_tests, "consumed every vector");
    assert_eq!((total, run), (83, 72), "the applicable subset");
}

// ── Block rules ─────────────────────────────────────────────────

/// Same seed, same entropy, same counter: the same output.
#[test]
fn deterministic_given_seed_entropy_counter() {
    let s = seed(9);
    let mut a = Hedged::new(&s, StdRng::seed_from_u64(42)).counting_from(3);
    let mut b = Hedged::new(&s, StdRng::seed_from_u64(42)).counting_from(3);
    assert_eq!(blocks(&mut a, 6), blocks(&mut b, 6));
}

/// Different seeds, the same entropy and counter: no block in common.
#[test]
fn seed_moves_every_block() {
    let mut a = Hedged::new(&seed(9), StdRng::seed_from_u64(42)).counting_from(0);
    let mut b = Hedged::new(&seed(8), StdRng::seed_from_u64(42)).counting_from(0);
    let (a, b) = (blocks(&mut a, 8), blocks(&mut b, 8));
    assert!(a.iter().all(|x| !b.contains(x)));
}

/// The same seed, a source that repeats its bytes, another counter: no
/// block in common, and none twice within one generator.
#[test]
fn counter_moves_every_block() {
    let mut a = Hedged::new(&seed(9), Stuck::new()).counting_from(0);
    let mut b = Hedged::new(&seed(9), Stuck::new()).counting_from(100);
    let (a, b) = (blocks(&mut a, 8), blocks(&mut b, 8));
    assert!(a.iter().all(|x| !b.contains(x)));
    for v in [&a, &b] {
        for (i, x) in v.iter().enumerate() {
            assert!(!v[i + 1..].contains(x));
        }
    }
}

/// The documented limit: the same seed, entropy, counter and context give
/// the same blocks.
#[test]
fn repeated_everything_repeats() {
    let s = seed(9);
    let life = || {
        Hedged::new(&s, StdRng::seed_from_u64(42))
            .with_context(b"label")
            .counting_from(11)
    };
    let (mut a, mut b) = (life(), life());
    assert_eq!(blocks(&mut a, 5), blocks(&mut b, 5));
}

/// A 64-byte fill is two 32-byte fills; a 5-byte fill takes a block and
/// keeps nothing; each block reads 32 bytes of the source, and so does each
/// `next_u32` and `next_u64`.
#[test]
fn one_block_per_32_bytes() {
    let s = seed(7);
    let g = |src| Hedged::new(&s, src).counting_from(0);
    let (mut a, mut b) = (g(StdRng::seed_from_u64(5)), g(StdRng::seed_from_u64(5)));
    let (mut one, mut two) = ([0u8; 64], [0u8; 64]);
    a.try_fill_bytes(&mut one).unwrap();
    b.try_fill_bytes(&mut two[..32]).unwrap();
    b.try_fill_bytes(&mut two[32..]).unwrap();
    assert_eq!(one, two);

    let mut c = g(StdRng::seed_from_u64(5));
    let mut short = [0u8; 5];
    c.try_fill_bytes(&mut short).unwrap();
    let mut next = [0u8; 32];
    c.try_fill_bytes(&mut next).unwrap();
    assert_eq!(short, one[..5]);
    assert_eq!(next, one[32..]);

    let stuck = Stuck::new();
    let read = Arc::clone(&stuck.read);
    let mut d = Hedged::new(&s, stuck).counting_from(0);
    let mut buf = [0u8; 65];
    d.try_fill_bytes(&mut buf).unwrap();
    assert_eq!(*read.lock().unwrap(), [32, 32, 32]);
    let _ = d.try_next_u32().unwrap();
    let _ = d.try_next_u64().unwrap();
    assert_eq!(*read.lock().unwrap(), [32; 5]);
    // `next_u32` is the first four bytes of a block, little-endian.
    let mut e = Hedged::new(&s, Stuck::new()).counting_from(0);
    let mut f = Hedged::new(&s, Stuck::new()).counting_from(0);
    let mut block = [0u8; 32];
    f.try_fill_bytes(&mut block).unwrap();
    assert_eq!(e.try_next_u32().unwrap().to_le_bytes(), block[..4]);
}

/// Without the per-instance override, two generators made from one seed
/// over a source that repeats its bytes never give the same block.
#[test]
fn counter_is_process_wide() {
    let s = seed(9);
    let mut a = Hedged::new(&s, Stuck::new());
    let mut b = Hedged::new(&s, Stuck::new());
    let mut seen = Vec::new();
    for _ in 0..4 {
        for g in [&mut a, &mut b] {
            let block = blocks(g, 1)[0];
            assert!(!seen.contains(&block), "no block twice");
            seen.push(block);
        }
    }
}

/// The counter's form for targets without 64-bit atomics, on an instance
/// of its own: it counts past 2^32 from a start just below it, and wraps
/// only at 2^64.
#[test]
fn counter_fallback_is_64_bits() {
    let counter = LockedCounter::new(u64::from(u32::MAX) - 1);
    let values: Vec<u64> = (0..4).map(|_| counter.next()).collect();
    let start = u64::from(u32::MAX) - 1;
    assert_eq!(values, [start, start + 1, start + 2, start + 3]);
    assert!(values[3] > u64::from(u32::MAX));
    let top = LockedCounter::new(u64::MAX);
    assert_eq!((top.next(), top.next()), (u64::MAX, 0));
}

/// A context moves every block; `with_context` replaces an earlier one.
#[test]
fn context_moves_every_block() {
    let s = seed(9);
    let g = || Hedged::new(&s, Stuck::new()).counting_from(0);
    let none = blocks(&mut g(), 4);
    let a = blocks(&mut g().with_context(b"a"), 4);
    let b = blocks(&mut g().with_context(b"b"), 4);
    for (x, y) in [(&none, &a), (&none, &b), (&a, &b)] {
        assert!(x.iter().all(|v| !y.contains(v)));
    }
    assert_eq!(blocks(&mut g().with_context(b"a").with_context(b"b"), 4), b);
    // An empty context is a context: it is not the absence of one.
    let empty = blocks(&mut g().with_context(b""), 4);
    assert!(empty.iter().all(|v| !none.contains(v)));
}

/// Over a fallible source the error is `E`'s and comes back from every
/// method; the per-instance counter did not move.
#[test]
fn entropy_error_is_returned() {
    let s = seed(1);
    let mut g = Hedged::new(
        &s,
        Failing {
            ok: 0,
            panics: false,
        },
    )
    .counting_from(5);
    let mut buf = [0u8; 32];
    assert_eq!(g.try_fill_bytes(&mut buf), Err(Dry));
    assert_eq!(g.try_next_u32(), Err(Dry));
    assert_eq!(g.try_next_u64(), Err(Dry));
    assert_eq!(g.own_counter, Some(5), "no block was counted");
    // The next block after a source recovers is the block at 5.
    g.entropy = Failing {
        ok: 1,
        panics: false,
    };
    let mut after = [0u8; 32];
    g.try_fill_bytes(&mut after).unwrap();
    let mut fresh = Hedged::new(
        &s,
        Failing {
            ok: 1,
            panics: false,
        },
    )
    .counting_from(5);
    assert_eq!(blocks(&mut fresh, 1)[0], after);
}

/// A 64-byte request whose second read fails returns the error and leaves
/// the destination zeroed; the same when the second read panics and the
/// unwind is caught.
#[test]
fn failed_fill_leaves_no_partial_output() {
    let s = seed(1);
    let mut g = Hedged::new(
        &s,
        Failing {
            ok: 1,
            panics: false,
        },
    );
    let mut dst = [0xAAu8; 64];
    assert_eq!(g.try_fill_bytes(&mut dst), Err(Dry));
    assert_eq!(dst, [0u8; 64]);

    let mut g = Hedged::new(
        &s,
        Failing {
            ok: 1,
            panics: true,
        },
    );
    let mut dst = [0xAAu8; 64];
    let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = g.try_fill_bytes(&mut dst);
    }));
    assert!(unwound.is_err());
    assert_eq!(dst, [0u8; 64]);
}

/// With seed, entropy and counter fixed, a block recomputed for each of a
/// small set of candidate contexts equals the original for the right
/// candidate only; with another seed, for none.
#[test]
fn secret_context_is_checkable_when_seed_and_entropy_are_known() {
    let block = |seed_byte: u8, context: &[u8]| {
        let mut g = Hedged::new(&seed(seed_byte), StdRng::seed_from_u64(42))
            .with_context(context)
            .counting_from(3);
        blocks(&mut g, 1)[0]
    };
    let secret = b"code-37";
    let original = block(9, secret);
    let candidates: Vec<Vec<u8>> = (0..100)
        .map(|i| format!("code-{i:02}").into_bytes())
        .collect();
    let matches: Vec<&Vec<u8>> = candidates
        .iter()
        .filter(|c| block(9, c) == original)
        .collect();
    assert_eq!(matches, [&secret.to_vec()]);
    assert!(candidates.iter().all(|c| block(8, c) != original));
}

// ── The seed ────────────────────────────────────────────────────

#[test]
fn zero_seed_is_refused() {
    assert_eq!(
        HedgedSeed::from_bytes(&[0; 32]).err(),
        Some(HedgedSeedError::AllZero)
    );
    assert_eq!(
        HedgedSeedError::AllZero.to_string(),
        "the hedged generator's seed is all zero bytes"
    );
    let mut one = [0u8; 32];
    one[31] = 1;
    assert!(HedgedSeed::from_bytes(&one).is_ok());
    assert_eq!(HedgedSeed::SIZE, 32);
}

/// Every generator made from one seed holds the same allocation.
#[test]
fn seed_is_shared_not_copied() {
    let s = seed(9);
    let a = Hedged::new(&s, Stuck::new());
    let b = Hedged::new(&s, Stuck::new());
    assert_eq!(
        Arc::strong_count(&s.seed),
        3,
        "one allocation, three holders"
    );
    assert!(Arc::ptr_eq(&s.seed, &a.seed) && Arc::ptr_eq(&a.seed, &b.seed));
    assert_eq!(**a.seed, [9; 32]);
}

// ── What is wiped ───────────────────────────────────────────────

/// The seed's allocation is wiped once, at its last holder, whichever that
/// is.
#[test]
fn seed_is_wiped_on_last_drop() {
    let s = seed(9);
    let g = Hedged::new(&s, Stuck::new());
    let h = Hedged::new(&s, Stuck::new());
    wipe_log::take();
    drop(s);
    assert_eq!(
        wipe_log::take(),
        Vec::<usize>::new(),
        "two generators still hold it"
    );
    drop(g);
    assert_eq!(
        wipe_log::take(),
        Vec::<usize>::new(),
        "one generator still holds it"
    );
    drop(h);
    assert_eq!(wipe_log::take(), [32], "the last holder wipes the seed");
}

/// For each block: the extracted key and the expanded output (64 bytes
/// each), then the 32 bytes read from the source.
#[test]
fn block_buffers_are_wiped() {
    let s = seed(9);
    let mut g = Hedged::new(&s, Stuck::new());
    wipe_log::take();
    let mut one = [0u8; 32];
    g.try_fill_bytes(&mut one).unwrap();
    assert_eq!(wipe_log::take(), [64, 64, 32]);
    let mut two = [0u8; 40];
    g.try_fill_bytes(&mut two).unwrap();
    assert_eq!(wipe_log::take(), [64, 64, 32, 64, 64, 32]);
    let _ = g.try_next_u64().unwrap();
    assert_eq!(wipe_log::take(), [64, 64, 32]);
    // The block's read failed: the source's buffer is still wiped.
    let mut f = Hedged::new(
        &s,
        Failing {
            ok: 0,
            panics: false,
        },
    );
    wipe_log::take();
    assert!(f.try_fill_bytes(&mut one).is_err());
    assert_eq!(wipe_log::take(), [32]);
}

/// The context digest is computed in a buffer that is wiped, kept in one
/// that is wiped on drop, and an earlier one is wiped when replaced.
#[test]
fn context_is_wiped() {
    let s = seed(9);
    let g = Hedged::new(&s, Stuck::new());
    wipe_log::take();
    let g = g.with_context(b"first");
    assert_eq!(wipe_log::take(), [64], "the digest's temporary");
    let g = g.with_context(b"second");
    assert_eq!(
        wipe_log::take(),
        [64, 64],
        "the temporary, then the earlier digest"
    );
    drop(g);
    assert_eq!(
        wipe_log::take(),
        [64],
        "the digest, on drop; the seed has another holder"
    );
}

/// `Debug` of the three types prints no key material.
#[test]
fn debug_prints_no_key() {
    let s = HedgedSeed::from_bytes(&[0x5a; 32]).unwrap();
    let g = Hedged::new(&s, Stuck::new()).with_context(b"label");
    assert_eq!(format!("{s:?}"), "HedgedSeed(..)");
    assert_eq!(format!("{g:?}"), "Hedged { .. }");
    let p = HedgedKem::new(g, EphemeralOnly::new);
    assert_eq!(format!("{p:?}"), "HedgedKem { .. }");
    for text in [format!("{s:#?}"), format!("{p:#?}")] {
        assert!(!text.contains("5a") && !text.contains("90"), "{text}");
    }
}
