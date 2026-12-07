//! Live PQNoise interop: one side hiss, the other clatter 2.3.0 over its
//! own ML-KEM (RustCrypto `ml-kem`, independent of hiss's cryptoxide).
//!
//! For each suite (the sixteen over the specification's four hashes:
//! ML-KEM-768 and -1024 × ChaChaPoly and AESGCM × SHA256, SHA512, BLAKE2s,
//! BLAKE2b; and two over SHA-384 through an adapter,
//! `MLKEM768_ChaChaPoly_SHA384` and `MLKEM1024_AESGCM_SHA384`) and each of
//! the 13 hiss patterns clatter also implements (the paper's 12 interactive
//! patterns and pqIKpsk1; clatter has 13 further PSK variants hiss does not
//! ship), three runs over the same coins:
//!
//! ```text
//!   reference  clatter initiator  <->  clatter responder
//!   A          hiss initiator     <->  clatter responder
//!   B          clatter initiator  <->  hiss responder
//! ```
//!
//! A and B must complete and equal the reference item for item: every
//! handshake message, four transport records (initiator, responder, an
//! empty initiator record, responder) and the handshake hash, which each
//! side also checks against its peer's. hiss writes its first record before
//! it reads clatter's, in both roles, so every pending side (three initiator
//! roles, eight responder roles) sends through `PendingTransport::send`
//! before it confirms on clatter's first record; every payload hiss reads as
//! `Claimed` is then `vouch`ed for. hiss must draw exactly as many
//! coins as clatter. Payload sizes vary by suite: `[3 5 16 1]` on half the
//! suites and `[200 1 64 33]` on the other half (message 1 to 4).
//!
//! hiss is driven by `tests/pqnoise_common` of the hiss crate — the same
//! driver hiss's own `tests/pqnoise_kat.rs` replays the frozen corpus with —
//! included here by path. Not covered here: pqN (clatter has none; hiss's
//! frozen self-lock and tamper sweep cover it) and empty handshake payloads
//! (`noise!` spells those as a different API; the two go-clatter vectors,
//! checked below against clatter and in hiss's KAT against hiss, have them).
//!
//! Also: Noise `Rekey` after a PQNoise handshake, against clatter's. The
//! negative controls at the end show that each kind of check can fail.
//!
//! # SHA-384
//!
//! clatter does not ship SHA-384. [`pq_clatter::ClatterSha384`] puts
//! RustCrypto `sha2::Sha384` behind clatter's `Hash` trait, with the name
//! `SHA384`, HASHLEN 48 and BLOCKLEN 128, which are hiss's choices; clatter's
//! own HMAC, HKDF, `InitializeSymmetric` and cipher-key truncation run over
//! it. Two suites run the full check above (416 + 52 = 468 runs in all).
//! Every protocol name they use is padded at HASHLEN 48, so one more run
//! takes a name longer than 48 bytes, which both sides hash; a negative
//! control pairs hiss's `Sha384` with clatter's SHA-512; and RFC 4231 cases
//! 1 to 5 check the adapter through clatter's own HMAC.

#[path = "../../tests/pqnoise_common/mod.rs"]
#[macro_use]
mod pqnoise_common;
mod pq_clatter;

use std::cell::Cell;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Once;

use clatter::bytearray::ByteArray;
use clatter::handshakepattern::HandshakePattern;
use clatter::traits::{Cipher as CCipher, Handshaker, Hash as CHash, Kem as CKem};
use clatter::{KeyPair, PqHandshakeCore};

use pq_clatter::{CParty, Run, SHAPES, Shape, Stream, cparties, draws, reference, reset};
use pqnoise_common::{Coins, Inputs, Peer, Tr};

const PRO: &[u8] = b"hiss x clatter live interop";
const PSK: [u8; 32] = [0xC3; 32];

fn transport() -> Vec<Vec<u8>> {
    vec![
        b"T_I #1".to_vec(),
        b"T_R #1 (longer than the first)".to_vec(),
        Vec::new(),
        b"T_R #2".to_vec(),
    ]
}

fn payloads(sizes: [usize; 4], n: usize) -> Vec<Vec<u8>> {
    (1..=n)
        .map(|k| (0..sizes[k - 1]).map(|j| (k * 37 + j * 11) as u8).collect())
        .collect()
}

// ── Quiet, labelled failures ────────────────────────────────────────

thread_local! {
    static QUIET: Cell<bool> = const { Cell::new(false) };
}

/// Run `f`, turning a panic into `Err(message)` without printing it.
fn guarded<R>(f: impl FnOnce() -> R) -> Result<R, String> {
    static HOOK: Once = Once::new();
    HOOK.call_once(|| {
        let default = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            if !QUIET.get() {
                default(info);
            }
        }));
    });
    QUIET.set(true);
    let r = catch_unwind(AssertUnwindSafe(f));
    QUIET.set(false);
    r.map_err(|e| {
        e.downcast_ref::<String>()
            .cloned()
            .or_else(|| e.downcast_ref::<&str>().map(|s| s.to_string()))
            .unwrap_or_else(|| "panic".into())
    })
}

/// Where two transcripts first differ, if they do.
fn first_difference(a: &Tr, b: &Tr) -> Option<usize> {
    if a == b {
        return None;
    }
    Some(
        a.iter()
            .zip(b)
            .position(|(x, y)| x != y)
            .unwrap_or(a.len().min(b.len())),
    )
}

// ── hiss suites ─────────────────────────────────────────────────────

macro_rules! hiss_suite {
    ($m:ident, $cu:ident, $ci:ident, $h:ident, $priv:ident, [$a:tt $b:tt $c:tt $d:tt]) => {
        pq_suite!(mod $m, $cu, $ci, $h, $priv, sizes [$a $b $c $d],
            patterns [pq_nn pq_nk pq_nx pq_kn pq_kk pq_kx pq_xn pq_xk pq_xx pq_in pq_ik pq_ix pq_ikpsk1]);
    };
}

hiss_suite!(h768_chachapoly_sha256, MlKem768, ChaChaPoly, Sha256, MlKem768PrivateKey, [3 5 16 1]);
hiss_suite!(h768_chachapoly_sha512, MlKem768, ChaChaPoly, Sha512, MlKem768PrivateKey, [200 1 64 33]);
hiss_suite!(h768_chachapoly_blake2s, MlKem768, ChaChaPoly, Blake2s, MlKem768PrivateKey, [3 5 16 1]);
hiss_suite!(h768_chachapoly_blake2b, MlKem768, ChaChaPoly, Blake2b, MlKem768PrivateKey, [200 1 64 33]);
hiss_suite!(h768_aesgcm_sha256, MlKem768, AesGcm, Sha256, MlKem768PrivateKey, [200 1 64 33]);
hiss_suite!(h768_aesgcm_sha512, MlKem768, AesGcm, Sha512, MlKem768PrivateKey, [3 5 16 1]);
hiss_suite!(h768_aesgcm_blake2s, MlKem768, AesGcm, Blake2s, MlKem768PrivateKey, [200 1 64 33]);
hiss_suite!(h768_aesgcm_blake2b, MlKem768, AesGcm, Blake2b, MlKem768PrivateKey, [3 5 16 1]);
hiss_suite!(h1024_chachapoly_sha256, MlKem1024, ChaChaPoly, Sha256, MlKem1024PrivateKey, [200 1 64 33]);
hiss_suite!(h1024_chachapoly_sha512, MlKem1024, ChaChaPoly, Sha512, MlKem1024PrivateKey, [3 5 16 1]);
hiss_suite!(h1024_chachapoly_blake2s, MlKem1024, ChaChaPoly, Blake2s, MlKem1024PrivateKey, [200 1 64 33]);
hiss_suite!(h1024_chachapoly_blake2b, MlKem1024, ChaChaPoly, Blake2b, MlKem1024PrivateKey, [3 5 16 1]);
hiss_suite!(h1024_aesgcm_sha256, MlKem1024, AesGcm, Sha256, MlKem1024PrivateKey, [3 5 16 1]);
hiss_suite!(h1024_aesgcm_sha512, MlKem1024, AesGcm, Sha512, MlKem1024PrivateKey, [200 1 64 33]);
hiss_suite!(h1024_aesgcm_blake2s, MlKem1024, AesGcm, Blake2s, MlKem1024PrivateKey, [3 5 16 1]);
hiss_suite!(h1024_aesgcm_blake2b, MlKem1024, AesGcm, Blake2b, MlKem1024PrivateKey, [200 1 64 33]);
hiss_suite!(h768_chachapoly_sha384, MlKem768, ChaChaPoly, Sha384, MlKem768PrivateKey, [3 5 16 1]);
hiss_suite!(h1024_aesgcm_sha384, MlKem1024, AesGcm, Sha384, MlKem1024PrivateKey, [200 1 64 33]);

type Drive = fn(&str, &Inputs, &mut dyn Peer) -> Tr;

/// What a hiss run is given: coins from the same stream the clatter party
/// in that role draws from.
fn inputs(run: &Run<'_>, hiss_init: bool, pl: Vec<Vec<u8>>, skew: bool) -> Inputs {
    let (own, other) = if hiss_init {
        (run.i_label, run.r_label)
    } else {
        (run.r_label, run.i_label)
    };
    let peer_has_static = if hiss_init {
        run.shape.r_static()
    } else {
        run.shape.i_static()
    };
    let own_has_static = if hiss_init {
        run.shape.i_static()
    } else {
        run.shape.r_static()
    };
    let mut coins = Stream::take(own, 1024);
    if skew {
        // Shift the handshake's coins by one byte, past the static key's
        // `d ‖ z`: the keys still agree, only the fresh draws move.
        coins.remove(if own_has_static { 64 } else { 0 });
    }
    Inputs {
        prologue: run.prologue.to_vec(),
        psk: run.psk,
        peer_static_seed: peer_has_static.then(|| Stream::take(other, 64).try_into().unwrap()),
        payloads: pl,
        transport: transport(),
        coins: Coins::new(coins),
    }
}

/// hiss in one role against clatter in the other. Returns the transcript
/// and how many coin bytes hiss drew. Call [`reset`] before.
fn hiss_vs_clatter<K: CKem, C: CCipher, H: CHash>(
    run: &Run<'_>,
    hiss_init: bool,
    inp: &Inputs,
    drive: Drive,
    tamper: Option<(usize, usize)>,
) -> (Tr, usize) {
    let (ci, cr) = cparties::<K, C, H>(run);
    let peer: CParty<K, C, H> = if hiss_init { cr } else { ci };
    let mut peer = Tamper {
        inner: peer,
        at: tamper,
        written: 0,
    };
    let t = drive(run.shape.name, inp, &mut peer);
    (t, inp.coins.used())
}

/// A clatter peer that can flip one byte of one message it writes:
/// `(message index among its writes, byte offset)`.
struct Tamper<P: Peer> {
    inner: P,
    at: Option<(usize, usize)>,
    written: usize,
}

impl<P: Peer> Peer for Tamper<P> {
    fn write(&mut self, payload: &[u8]) -> Vec<u8> {
        let mut m = self.inner.write(payload);
        if let Some((w, off)) = self.at
            && w == self.written
        {
            // usize::MAX means the last byte.
            let off = if off == usize::MAX {
                m.len() - 1
            } else {
                off % m.len()
            };
            m[off] ^= 0x01;
        }
        self.written += 1;
        m
    }
    fn read(&mut self, msg: &[u8]) -> Vec<u8> {
        self.inner.read(msg)
    }
    fn send(&mut self, pt: &[u8]) -> Vec<u8> {
        self.inner.send(pt)
    }
    fn recv(&mut self, ct: &[u8]) -> Vec<u8> {
        self.inner.recv(ct)
    }
    fn hash(&self) -> Vec<u8> {
        self.inner.hash()
    }
}

fn run_for<'a>(sh: &'a Shape, suite_idx: u64, pat_idx: u64) -> Run<'a> {
    Run {
        shape: sh,
        pattern: sh.pattern(),
        prologue: PRO,
        psk: sh.psk_at.map(|_| PSK),
        i_label: 0x7000 + 0x100 * suite_idx + 2 * pat_idx,
        r_label: 0x7001 + 0x100 * suite_idx + 2 * pat_idx,
    }
}

fn drawn(label: u64) -> usize {
    draws(label).iter().map(Vec::len).sum()
}

/// The full check for one suite: 13 patterns × both role assignments.
/// Returns the number of byte-exact runs; panics listing every failure.
fn check_suite<K: CKem, C: CCipher, H: CHash>(
    suite_idx: u64,
    init: Drive,
    resp: Drive,
    sizes: [usize; 4],
) -> usize {
    let mut exact = 0;
    let mut bad = Vec::new();
    for (pat_idx, sh) in SHAPES.iter().enumerate() {
        let run = run_for(sh, suite_idx, pat_idx as u64);
        let pl = payloads(sizes, sh.n_msgs());
        reset();
        let reference = match guarded(|| reference::<K, C, H>(&run, &pl, &transport())) {
            Ok(r) => r,
            Err(e) => {
                bad.push(format!("{}: clatter to clatter: {e}", sh.name));
                continue;
            }
        };
        let used = [drawn(run.i_label), drawn(run.r_label)];
        assert_eq!(reference.len(), sh.n_msgs() + 5);
        for hiss_init in [true, false] {
            let who = if hiss_init {
                "hiss-I/clatter-R"
            } else {
                "clatter-I/hiss-R"
            };
            reset();
            let inp = inputs(&run, hiss_init, pl.clone(), false);
            let drive = if hiss_init { init } else { resp };
            match guarded(|| hiss_vs_clatter::<K, C, H>(&run, hiss_init, &inp, drive, None)) {
                Ok((t, n)) => {
                    let want = used[usize::from(!hiss_init)];
                    if let Some(at) = first_difference(&t, &reference) {
                        bad.push(format!(
                            "{} {who}: transcript differs at item {at}",
                            sh.name
                        ));
                    } else if n != want {
                        bad.push(format!(
                            "{} {who}: hiss drew {n} coin bytes, clatter {want}",
                            sh.name
                        ));
                    } else {
                        exact += 1;
                    }
                }
                Err(e) => bad.push(format!("{} {who}: {e}", sh.name)),
            }
        }
    }
    assert!(
        bad.is_empty(),
        "{} failures:\n{}",
        bad.len(),
        bad.join("\n")
    );
    exact
}

macro_rules! interop_tests {
    ($($test:ident: $idx:expr, $m:ident, $ck:ident, $cc:ident, $ch:ident, [$($s:expr),*];)*) => {$(
        #[test]
        fn $test() {
            use clatter::crypto::cipher::$cc;
            use clatter::crypto::hash::$ch;
            use clatter::crypto::kem::rust_crypto_ml_kem::$ck;
            let n = check_suite::<$ck, $cc, $ch>($idx, $m::initiator, $m::responder, [$($s),*]);
            assert_eq!(n, 2 * SHAPES.len());
        }
    )*};
}

interop_tests! {
    interop_mlkem768_chachapoly_sha256: 0, h768_chachapoly_sha256, MlKem768, ChaChaPoly, Sha256, [3, 5, 16, 1];
    interop_mlkem768_chachapoly_sha512: 1, h768_chachapoly_sha512, MlKem768, ChaChaPoly, Sha512, [200, 1, 64, 33];
    interop_mlkem768_chachapoly_blake2s: 2, h768_chachapoly_blake2s, MlKem768, ChaChaPoly, Blake2s, [3, 5, 16, 1];
    interop_mlkem768_chachapoly_blake2b: 3, h768_chachapoly_blake2b, MlKem768, ChaChaPoly, Blake2b, [200, 1, 64, 33];
    interop_mlkem768_aesgcm_sha256: 4, h768_aesgcm_sha256, MlKem768, AesGcm, Sha256, [200, 1, 64, 33];
    interop_mlkem768_aesgcm_sha512: 5, h768_aesgcm_sha512, MlKem768, AesGcm, Sha512, [3, 5, 16, 1];
    interop_mlkem768_aesgcm_blake2s: 6, h768_aesgcm_blake2s, MlKem768, AesGcm, Blake2s, [200, 1, 64, 33];
    interop_mlkem768_aesgcm_blake2b: 7, h768_aesgcm_blake2b, MlKem768, AesGcm, Blake2b, [3, 5, 16, 1];
    interop_mlkem1024_chachapoly_sha256: 8, h1024_chachapoly_sha256, MlKem1024, ChaChaPoly, Sha256, [200, 1, 64, 33];
    interop_mlkem1024_chachapoly_sha512: 9, h1024_chachapoly_sha512, MlKem1024, ChaChaPoly, Sha512, [3, 5, 16, 1];
    interop_mlkem1024_chachapoly_blake2s: 10, h1024_chachapoly_blake2s, MlKem1024, ChaChaPoly, Blake2s, [200, 1, 64, 33];
    interop_mlkem1024_chachapoly_blake2b: 11, h1024_chachapoly_blake2b, MlKem1024, ChaChaPoly, Blake2b, [3, 5, 16, 1];
    interop_mlkem1024_aesgcm_sha256: 12, h1024_aesgcm_sha256, MlKem1024, AesGcm, Sha256, [3, 5, 16, 1];
    interop_mlkem1024_aesgcm_sha512: 13, h1024_aesgcm_sha512, MlKem1024, AesGcm, Sha512, [200, 1, 64, 33];
    interop_mlkem1024_aesgcm_blake2s: 14, h1024_aesgcm_blake2s, MlKem1024, AesGcm, Blake2s, [3, 5, 16, 1];
    interop_mlkem1024_aesgcm_blake2b: 15, h1024_aesgcm_blake2b, MlKem1024, AesGcm, Blake2b, [200, 1, 64, 33];
}

// ── SHA-384, through the adapter ────────────────────────────────────

#[test]
fn interop_mlkem768_chachapoly_sha384() {
    use clatter::crypto::cipher::ChaChaPoly;
    use clatter::crypto::kem::rust_crypto_ml_kem::MlKem768;
    use pq_clatter::ClatterSha384;
    assert_eq!(<ClatterSha384 as CHash>::hash_len(), 48);
    assert_eq!(<ClatterSha384 as CHash>::block_len(), 128);
    let n = check_suite::<MlKem768, ChaChaPoly, ClatterSha384>(
        16,
        h768_chachapoly_sha384::initiator,
        h768_chachapoly_sha384::responder,
        [3, 5, 16, 1],
    );
    assert_eq!(n, 2 * SHAPES.len());
}

#[test]
fn interop_mlkem1024_aesgcm_sha384() {
    use clatter::crypto::cipher::AesGcm;
    use clatter::crypto::kem::rust_crypto_ml_kem::MlKem1024;
    use pq_clatter::ClatterSha384;
    let n = check_suite::<MlKem1024, AesGcm, ClatterSha384>(
        17,
        h1024_aesgcm_sha384::initiator,
        h1024_aesgcm_sha384::responder,
        [200, 1, 64, 33],
    );
    assert_eq!(n, 2 * SHAPES.len());
}

/// A protocol name longer than HASHLEN 48, so `InitializeSymmetric` takes
/// its hashing branch on both sides: pqNN's tokens under the wire name
/// `pqNNhashbranchprobe`, hiss against clatter's `HandshakePattern::new`
/// under the same name. Every name the two suites above use is at most 42
/// bytes, so padded; this is the live check of the other branch.
#[test]
#[allow(dead_code)] // message-size types `noise!` declares, unused here
fn long_protocol_name_takes_the_hash_branch_sha384() {
    use clatter::crypto::cipher::ChaChaPoly as CC;
    use clatter::crypto::kem::rust_crypto_ml_kem::MlKem768 as CK;
    use clatter::handshakepattern::Token;
    use hiss::noise::{ChaChaPoly, MlKem768, Sha384};
    use hiss::provider::EphemeralOnly;
    use pq_clatter::ClatterSha384;
    use pqnoise_common::arr;
    const WIRE: &str = "pqNNhashbranchprobe";
    let full = format!("Noise_{WIRE}_MLKEM768_ChaChaPoly_SHA384");
    assert!(full.len() > 48, "{full}: {} bytes", full.len());
    hiss::noise! { pub Long as "pqNNhashbranchprobe"<MlKem768, ChaChaPoly, Sha384> { -> e [3] <- ekem [5] } }
    // The name hiss mixes in is the one checked above.
    assert_eq!(
        hiss::noise::Noise::<Long, MlKem768, ChaChaPoly, Sha384>::new().to_string(),
        full
    );
    let r = Run {
        shape: pq_clatter::shape("pqNN"),
        pattern: HandshakePattern::new(WIRE, &[], &[], &[&[Token::E]], &[&[Token::Ekem]]),
        prologue: b"hiss x clatter long name",
        psk: None,
        i_label: 0x9200,
        r_label: 0x9201,
    };
    reset();
    let (_, mut cr) = cparties::<CK, CC, ClatterSha384>(&r);
    let coins = Coins::new(Stream::take(r.i_label, 64));
    let (m1, hs) = Long::initiator(EphemeralOnly::new(coins.clone()), r.prologue)
        .write_message_1(&[1, 2, 3])
        .unwrap();
    assert_eq!(cr.read(&m1), [1, 2, 3]);
    let (_, mut tr) = hs.read_message_2(arr(&cr.write(&[9; 5]))).unwrap();
    assert_eq!(coins.used(), coins.len());
    exchange(&mut tr, &mut cr, b"after the long name");
    assert_eq!(tr.session_id().as_bytes().len(), 48);
    assert_eq!(tr.session_id().as_bytes(), &cr.hash()[..]);
}

/// clatter's own HMAC (`Hash::hmac`) over [`pq_clatter::ClatterSha384`]
/// gives RFC 4231's HMAC-SHA-384 values (§4, cases 1 to 5; case 5 compared
/// on its first 16 bytes). Cases 6 and 7 use 131-byte keys, longer than the
/// block, which clatter's `hmac_many` does not accept (`assert!(key.len()
/// <= block_len)`). This checks the adapter against the standard with no
/// hiss code involved.
#[test]
fn clatter_hmac_over_the_sha384_adapter_matches_rfc4231() {
    use pq_clatter::ClatterSha384;
    for (n, key, data, want) in rfc4231_cases_1_to_5() {
        let got = <ClatterSha384 as CHash>::hmac(&key, &data);
        assert_eq!(
            hex::encode(&got.as_slice()[..want.len() / 2]),
            want,
            "RFC 4231 case {n}"
        );
    }
}

/// RFC 4231 §4 test cases 1 to 5 for HMAC-SHA-384: `(case, key, data,
/// expected hex)`; case 5's expected value is its 128-bit truncation.
fn rfc4231_cases_1_to_5() -> [(u8, Vec<u8>, Vec<u8>, &'static str); 5] {
    [
        (
            1,
            vec![0x0b; 20],
            b"Hi There".to_vec(),
            "afd03944d84895626b0825f4ab46907f15f9dadbe4101ec682aa034c7cebc59cfaea9ea9076ede7f4af152e8b2fa9cb6",
        ),
        (
            2,
            b"Jefe".to_vec(),
            b"what do ya want for nothing?".to_vec(),
            "af45d2e376484031617f78d2b58a6b1b9c7ef464f5a01b47e42ec3736322445e8e2240ca5e69e2c78b3239ecfab21649",
        ),
        (
            3,
            vec![0xaa; 20],
            vec![0xdd; 50],
            "88062608d3e6ad8a0aa2ace014c8a86f0aa635d947ac9febe83ef4e55966144b2a5ab39dc13814b94e3ab6e101a34f27",
        ),
        (
            4,
            (0x01..=0x19).collect(),
            vec![0xcd; 50],
            "3e8a69b7783c25851933ab6290af6ca77a9981480850009cc5577c6e1f573b4e6801dd23c4a7d679ccf8a386c674cffb",
        ),
        (
            5,
            vec![0x0c; 20],
            b"Test With Truncation".to_vec(),
            "3abf34c3503b2a23a46efc619baef897",
        ),
    ]
}

// ── clatter's own constructors, and its pqKN ────────────────────────

/// clatter's built-in constructors build the same tokens as this file's
/// table, all under the right name **except pqKN**: clatter 2.3.0's
/// `noise_pqkn()` carries the name "pqNK" (`docs/pqnoise.md`, § What is
/// unstandardised or unproven). This test pins that observation: it goes
/// red the day clatter renames it, which is the day the doc can change.
#[test]
fn clatter_builtin_constructors_match_the_table_except_pqkn_name() {
    use clatter::handshakepattern::*;
    let built: Vec<(&str, HandshakePattern)> = vec![
        ("pqNN", noise_pqnn()),
        ("pqNK", noise_pqnk()),
        ("pqNX", noise_pqnx()),
        ("pqKN", noise_pqkn()),
        ("pqKK", noise_pqkk()),
        ("pqKX", noise_pqkx()),
        ("pqXN", noise_pqxn()),
        ("pqXK", noise_pqxk()),
        ("pqXX", noise_pqxx()),
        ("pqIN", noise_pqin()),
        ("pqIK", noise_pqik()),
        ("pqIX", noise_pqix()),
        ("pqIKpsk1", noise_pqik_psk1()),
    ];
    assert_eq!(built.len(), SHAPES.len());
    for ((name, b), sh) in built.iter().zip(SHAPES) {
        assert_eq!(*name, sh.name);
        let mine = sh.pattern();
        let strip = |p: &HandshakePattern| format!("{p:?}").replace(p.get_name(), "<name>");
        assert_eq!(
            strip(b),
            strip(&mine),
            "{name}: clatter's tokens differ from the table"
        );
        if *name == "pqKN" {
            assert_eq!(
                b.get_name(),
                "pqNK",
                "clatter's pqKN constructor name changed"
            );
            assert_eq!(mine.get_name(), "pqKN");
        } else {
            assert_eq!(b.get_name(), mine.get_name(), "{name}: name");
        }
    }
}

/// Consequence of the above: hiss's pqKN and clatter's built-in pqKN do not
/// interoperate in either role (the protocol name feeds `h` and the chaining
/// key), while the same tokens under the right name do (the interop tests).
#[test]
fn clatter_builtin_pqkn_does_not_interoperate_with_hiss_pqkn() {
    use clatter::crypto::cipher::ChaChaPoly;
    use clatter::crypto::hash::Sha256;
    use clatter::crypto::kem::rust_crypto_ml_kem::MlKem768;
    let sh = pq_clatter::shape("pqKN");
    let mut run = run_for(sh, 99, 0);
    run.pattern = clatter::handshakepattern::noise_pqkn();
    let pl = payloads([3, 5, 16, 1], 2);
    for hiss_init in [true, false] {
        reset();
        let inp = inputs(&run, hiss_init, pl.clone(), false);
        let drive: Drive = if hiss_init {
            h768_chachapoly_sha256::initiator
        } else {
            h768_chachapoly_sha256::responder
        };
        let r = guarded(|| {
            hiss_vs_clatter::<MlKem768, ChaChaPoly, Sha256>(&run, hiss_init, &inp, drive, None)
        });
        assert!(
            r.is_err(),
            "hiss pqKN interoperated with clatter's noise_pqkn() (hiss initiator: {hiss_init})"
        );
    }
}

// ── Rekey after a PQNoise handshake ─────────────────────────────────

/// One record each way, each side reading the other's.
fn exchange<P: hiss::noise::Protocol, K: CKem, C: CCipher, H: CHash>(
    tr: &mut hiss::noise::Transport<P>,
    c: &mut CParty<K, C, H>,
    msg: &[u8],
) {
    let rec = pqnoise_common::tsend(tr, msg);
    assert_eq!(c.recv(&rec), msg, "clatter read hiss's record");
    let rec = c.send(msg);
    assert_eq!(
        pqnoise_common::trecv(tr, &rec),
        msg,
        "hiss read clatter's record"
    );
}

/// hiss rekeys its transport; clatter rekeys both of its directions.
fn rekey_both<P: hiss::noise::Protocol, K: CKem, C: CCipher, H: CHash>(
    tr: &mut hiss::noise::Transport<P>,
    c: &mut CParty<K, C, H>,
) {
    tr.rekey().unwrap();
    let ts = c.ts.as_mut().expect("clatter transport");
    ts.rekey_sender().unwrap();
    ts.rekey_receiver().unwrap();
}

/// Noise `Rekey` on both directions after a PQNoise handshake: hiss's
/// `Transport::rekey` against clatter's `rekey_sender` + `rekey_receiver`,
/// several rounds, records (empty ones too) both ways after each. Once with
/// hiss as a confirmed initiator (pqNN), once as a pending responder (pqIK)
/// that sends before it confirms.
macro_rules! rekey_test {
    ($test:ident, $cu:ident, $ci:ident, $h:ident) => {
        #[test]
        #[allow(dead_code)] // message-size types `noise!` declares, unused here
        fn $test() {
            use clatter::crypto::cipher::$ci as CC;
            use clatter::crypto::hash::$h as CH;
            use clatter::crypto::kem::rust_crypto_ml_kem::$cu as CK;
            use hiss::noise::{$ci, $cu, $h};
            use hiss::provider::{CryptoKeyProvider, EphemeralOnly};
            use pqnoise_common::arr;
            let run = |name| {
                let sh = pq_clatter::shape(name);
                Run {
                    shape: sh,
                    pattern: sh.pattern(),
                    prologue: b"hiss x clatter rekey",
                    psk: None,
                    i_label: 0x9100,
                    r_label: 0x9101,
                }
            };

            hiss::noise! { pub PqNN as "pqNN"<$cu, $ci, $h> { -> e [3] <- ekem [5] } }
            let r = run("pqNN");
            reset();
            let (_, mut cr) = cparties::<CK, CC, CH>(&r);
            let coins = Coins::new(Stream::take(r.i_label, 64));
            let (m1, hs) = PqNN::initiator(EphemeralOnly::new(coins.clone()), r.prologue)
                .write_message_1(&[1, 2, 3])
                .unwrap();
            assert_eq!(cr.read(&m1), [1, 2, 3]);
            let (_, mut tr) = hs.read_message_2(arr(&cr.write(&[9; 5]))).unwrap();
            assert_eq!(coins.used(), coins.len());
            exchange(&mut tr, &mut cr, b"before");
            for round in 0..3u8 {
                rekey_both(&mut tr, &mut cr);
                exchange(&mut tr, &mut cr, &[round; 40]);
                exchange(&mut tr, &mut cr, b"");
            }
            assert_eq!(tr.session_id().as_bytes(), &cr.hash()[..]);

            hiss::noise! { pub PqIK as "pqIK"<$cu, $ci, $h> { <- s ... -> skem, e, s [3] <- ekem, skem [5] } }
            let r = run("pqIK");
            reset();
            let (mut ci, _) = cparties::<CK, CC, CH>(&r);
            let coins = Coins::new(Stream::take(r.r_label, 128));
            let mut pr = EphemeralOnly::new(coins.clone());
            let s = CryptoKeyProvider::<$cu>::generate_static_key(&mut pr).unwrap();
            let (_, hs) = PqIK::responder(pr, r.prologue, s)
                .unwrap()
                .read_message_1(arr(&ci.write(&[1, 2, 3])))
                .unwrap();
            let (m2, mut pending) = hs.write_message_2(&[9; 5]).unwrap();
            assert_eq!(ci.read(&m2), [9; 5]);
            assert_eq!(coins.used(), coins.len());
            let mut b = [0u8; 64];
            let n = pending.send(b"pending R1", &mut b).unwrap();
            assert_eq!(ci.recv(&b[..n]), b"pending R1");
            let rec = ci.send(b"I1");
            let mut o = [0u8; 64];
            let (n, mut tr) = pending
                .confirm(&rec, &mut o)
                .map_err(hiss::noise::HandshakeError::from)
                .unwrap();
            assert_eq!(&o[..n], b"I1");
            for round in 0..2u8 {
                rekey_both(&mut tr, &mut ci);
                exchange(&mut tr, &mut ci, &[round; 17]);
            }
            assert_eq!(tr.session_id().as_bytes(), &ci.hash()[..]);
        }
    };
}

rekey_test!(
    rekey_mlkem768_chachapoly_sha256,
    MlKem768,
    ChaChaPoly,
    Sha256
);
rekey_test!(rekey_mlkem1024_aesgcm_blake2b, MlKem1024, AesGcm, Blake2b);

// ── Negative controls: the checks above can fail ───────────────────

/// hiss's handshake coins shifted by one byte (its static key unchanged):
/// every run still completes against clatter — a shifted stream is still a
/// valid one — and every transcript differs from the reference, in every
/// pattern and both roles. Only the comparison can notice.
#[test]
fn negative_control_skewed_coins_never_match() {
    use clatter::crypto::cipher::AesGcm;
    use clatter::crypto::hash::Blake2b;
    use clatter::crypto::kem::rust_crypto_ml_kem::MlKem1024;
    let (init, resp): (Drive, Drive) = (
        h1024_aesgcm_blake2b::initiator,
        h1024_aesgcm_blake2b::responder,
    );
    let mut completed = 0;
    for (pat_idx, sh) in SHAPES.iter().enumerate() {
        let run = run_for(sh, 15, pat_idx as u64);
        let pl = payloads([200, 1, 64, 33], sh.n_msgs());
        reset();
        let reference = reference::<MlKem1024, AesGcm, Blake2b>(&run, &pl, &transport());
        for hiss_init in [true, false] {
            reset();
            let inp = inputs(&run, hiss_init, pl.clone(), true);
            let drive = if hiss_init { init } else { resp };
            let (t, _) =
                hiss_vs_clatter::<MlKem1024, AesGcm, Blake2b>(&run, hiss_init, &inp, drive, None);
            assert!(
                first_difference(&t, &reference).is_some(),
                "{}: skewed coins still matched (hiss initiator: {hiss_init})",
                sh.name
            );
            completed += 1;
        }
    }
    assert_eq!(completed, 2 * SHAPES.len());
}

/// One flipped bit in any message clatter writes — first byte, last byte or
/// middle — in every pattern and both roles: the run never completes, and
/// where it stops is pinned. hiss's own read refuses the message with
/// `DecryptionFailed`, except for a first message that travels in clear
/// (pqNN, NX, KN, KX, XN, XX, IN, IX; `docs/pqnoise.md`): there hiss has
/// no key yet and nothing to refuse, and the run fails later — at clatter's
/// read of the next message, or at the driver's check of a plain payload.
#[test]
fn negative_control_tampered_clatter_message_is_refused() {
    use clatter::crypto::cipher::ChaChaPoly;
    use clatter::crypto::hash::Sha256;
    use clatter::crypto::kem::rust_crypto_ml_kem::MlKem768;
    let (init, resp): (Drive, Drive) = (
        h768_chachapoly_sha256::initiator,
        h768_chachapoly_sha256::responder,
    );
    const CLEAR_MSG1: [&str; 8] = [
        "pqNN", "pqNX", "pqKN", "pqKX", "pqXN", "pqXX", "pqIN", "pqIX",
    ];
    let (mut by_hiss, mut later) = (0, 0);
    for (pat_idx, sh) in SHAPES.iter().enumerate() {
        let run = run_for(sh, 0, pat_idx as u64);
        let pl = payloads([3, 5, 16, 1], sh.n_msgs());
        for hiss_init in [true, false] {
            let writes = if hiss_init {
                sh.r_msgs.len()
            } else {
                sh.i_msgs.len()
            };
            for w in 0..writes {
                for off in [0usize, 700, usize::MAX] {
                    reset();
                    let inp = inputs(&run, hiss_init, pl.clone(), false);
                    let drive = if hiss_init { init } else { resp };
                    let r = guarded(|| {
                        hiss_vs_clatter::<MlKem768, ChaChaPoly, Sha256>(
                            &run,
                            hiss_init,
                            &inp,
                            drive,
                            Some((w, off)),
                        )
                    });
                    let e = match r {
                        Ok(_) => panic!(
                            "{}: tampered message {w} at {off} accepted (hiss initiator: {hiss_init})",
                            sh.name
                        ),
                        Err(e) => e,
                    };
                    let clear = !hiss_init && w == 0 && CLEAR_MSG1.contains(&sh.name);
                    let hiss_refused = e.ends_with("Err` value: DecryptionFailed");
                    let fails_later =
                        e.starts_with("clatter read: ") || e.contains("payload 1 as hiss read it");
                    assert!(
                        if clear { fails_later } else { hiss_refused },
                        "{}: tampered message {w} at {off} (hiss initiator: {hiss_init}): {e}",
                        sh.name
                    );
                    if clear {
                        later += 1;
                    } else {
                        by_hiss += 1;
                    }
                }
            }
        }
    }
    assert_eq!(
        by_hiss + later,
        3 * SHAPES.iter().map(|s| s.n_msgs()).sum::<usize>()
    );
    assert_eq!((by_hiss, later), (81, 3 * CLEAR_MSG1.len()));
}

/// hiss over `Sha384` against clatter over its own SHA-512 (another hash
/// under another name), same coins: no run is byte-exact, in any pattern
/// or role. The comparison the SHA-384 suites pass is not one any pair of
/// hashes would pass.
#[test]
fn negative_control_sha384_against_clatter_sha512_never_matches() {
    use clatter::crypto::cipher::ChaChaPoly;
    use clatter::crypto::hash::Sha512;
    use clatter::crypto::kem::rust_crypto_ml_kem::MlKem768;
    let r = guarded(|| {
        check_suite::<MlKem768, ChaChaPoly, Sha512>(
            16,
            h768_chachapoly_sha384::initiator,
            h768_chachapoly_sha384::responder,
            [3, 5, 16, 1],
        )
    });
    let e = r.expect_err("hiss Sha384 matched clatter SHA-512");
    // `check_suite` lists every failing run: all 26 failed.
    assert!(
        e.starts_with(&format!("{} failures:", 2 * SHAPES.len())),
        "{e}"
    );
}

/// A different prologue on the hiss side, and (pqIKpsk1) a different PSK:
/// never a completed, matching run.
#[test]
fn negative_control_prologue_and_psk_mismatch_fail() {
    use clatter::crypto::cipher::AesGcm;
    use clatter::crypto::hash::Sha512;
    use clatter::crypto::kem::rust_crypto_ml_kem::MlKem768;
    let (init, resp): (Drive, Drive) =
        (h768_aesgcm_sha512::initiator, h768_aesgcm_sha512::responder);
    for (pat_idx, sh) in SHAPES.iter().enumerate() {
        let run = run_for(sh, 5, pat_idx as u64);
        let pl = payloads([3, 5, 16, 1], sh.n_msgs());
        for hiss_init in [true, false] {
            let drive = if hiss_init { init } else { resp };
            reset();
            let mut inp = inputs(&run, hiss_init, pl.clone(), false);
            inp.prologue.push(b'!');
            let r = guarded(|| {
                hiss_vs_clatter::<MlKem768, AesGcm, Sha512>(&run, hiss_init, &inp, drive, None)
            });
            assert!(
                r.is_err(),
                "{}: prologue mismatch completed (hiss initiator: {hiss_init})",
                sh.name
            );
            if sh.psk_at.is_some() {
                reset();
                let mut inp = inputs(&run, hiss_init, pl.clone(), false);
                inp.psk = Some([0x3C; 32]);
                let r = guarded(|| {
                    hiss_vs_clatter::<MlKem768, AesGcm, Sha512>(&run, hiss_init, &inp, drive, None)
                });
                assert!(
                    r.is_err(),
                    "{}: psk mismatch completed (hiss initiator: {hiss_init})",
                    sh.name
                );
            }
        }
    }
}

// ── go-clatter's published vectors, against clatter ─────────────────

thread_local! {
    static COUNTER: Cell<u64> = const { Cell::new(0xdead_beef) };
}

/// go-clatter's generator RNG (`DummyRng(0xdeadbeef)`): one counter shared
/// by both parties; byte `i` is `(0xdeadbeef + i) mod 256`.
#[derive(Default, Clone)]
struct GoRng;

impl rand_core06::RngCore for GoRng {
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
        for b in d {
            let v = COUNTER.get();
            COUNTER.set(v.wrapping_add(1));
            *b = (v % 256) as u8;
        }
    }
    fn try_fill_bytes(&mut self, d: &mut [u8]) -> Result<(), rand_core06::Error> {
        self.fill_bytes(d);
        Ok(())
    }
}

impl rand_core06::CryptoRng for GoRng {}

/// A go-clatter vector: prologue, handshake messages, handshake hash,
/// transport records.
type GoVector = (Vec<u8>, Vec<Vec<u8>>, Vec<u8>, Vec<Vec<u8>>);

fn go_vector(file: &str) -> GoVector {
    let path = format!(
        "{}/../tests/vectors/pqnoise/go-clatter/{file}",
        env!("CARGO_MANIFEST_DIR")
    );
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    let (mut pro, mut msgs, mut hash, mut tr) = (vec![], vec![], vec![], vec![]);
    for line in text.lines() {
        if let Some((k, v)) = line.split_once(": ") {
            let v = hex::decode(v.trim());
            match k {
                "prologue_hex" => pro = v.unwrap(),
                "handshake_hash" => hash = v.unwrap(),
                _ if k.starts_with("msg[") => msgs.push(v.unwrap()),
                _ if k.starts_with("transport[") => tr.push(v.unwrap()),
                _ => {}
            }
        }
    }
    (pro, msgs, hash, tr)
}

fn go_replay<K: CKem, C: CCipher, H: CHash>(pattern: HandshakePattern, pre_r: bool, file: &str) {
    let (pro, msgs, hash, tr) = go_vector(file);
    COUNTER.set(0xdead_beef);
    let ik: KeyPair<K::PubKey, K::SecretKey> = K::genkey_rng(&mut GoRng).unwrap();
    let rk: KeyPair<K::PubKey, K::SecretKey> = K::genkey_rng(&mut GoRng).unwrap();
    let rpub = K::PubKey::from_slice(rk.public.as_slice());
    let rs = pre_r.then_some(rpub);
    let mut i = PqHandshakeCore::<K, K, C, H, GoRng>::new(
        pattern.clone(),
        &pro,
        true,
        Some(ik),
        None,
        rs,
        None,
    )
    .unwrap();
    let mut r =
        PqHandshakeCore::<K, K, C, H, GoRng>::new(pattern, &pro, false, Some(rk), None, None, None)
            .unwrap();
    let mut buf = vec![0u8; 8192];
    let mut out = vec![0u8; 8192];
    for (k, want) in msgs.iter().enumerate() {
        let (w, rd) = if k % 2 == 0 {
            (&mut i, &mut r)
        } else {
            (&mut r, &mut i)
        };
        let n = w.write_message(&[], &mut buf).unwrap();
        assert_eq!(&buf[..n], &want[..], "{file}: msg[{k}]");
        rd.read_message(&buf[..n], &mut out).unwrap();
    }
    let mut ti = i.finalize().unwrap();
    let mut tr_ = r.finalize().unwrap();
    assert_eq!(
        ti.get_handshake_hash().as_slice(),
        &hash[..],
        "{file}: hash"
    );
    let pts: [&[u8]; 3] = [
        b"Scream without a sound",
        b"Flying off the handle",
        b"Eugene gene the dance machine",
    ];
    for (j, pt) in pts.iter().enumerate() {
        let (w, rd) = if j % 2 == 0 {
            (&mut ti, &mut tr_)
        } else {
            (&mut tr_, &mut ti)
        };
        let n = w.send(pt, &mut buf).unwrap();
        assert_eq!(&buf[..n], &tr[j][..], "{file}: transport[{j}]");
        let m = rd.receive(&buf[..n], &mut out).unwrap();
        assert_eq!(&out[..m], *pt);
    }
}

/// clatter as resolved today still writes go-clatter's two published
/// plain-PQNoise vectors, pqIK and pqXX (which go-clatter generated from
/// Rust clatter 2.2.0).
#[test]
fn clatter_reproduces_go_clatter_vectors() {
    use clatter::crypto::cipher::{AesGcm, ChaChaPoly};
    use clatter::crypto::hash::{Sha256, Sha512};
    use clatter::crypto::kem::rust_crypto_ml_kem::MlKem768;
    use clatter::handshakepattern::{noise_pqik, noise_pqxx};
    go_replay::<MlKem768, AesGcm, Sha512>(noise_pqik(), true, "pq_ik_mlkem768_aes_sha512.txt");
    go_replay::<MlKem768, ChaChaPoly, Sha256>(
        noise_pqxx(),
        false,
        "pq_xx_mlkem768_chacha_sha256.txt",
    );
}
