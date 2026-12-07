//! `Hedged`, `HedgedSeed` and `HedgedKem` through the public API: real
//! handshakes over them, the draws the inner provider makes, the
//! wrapper's check, its errors, and a failing source.
//!
//! None of these tests repeats a generator's state: the block counter is
//! process-wide, and only the crate's unit tests can give a generator a
//! counter of its own. Those tests are in `src/provider/hedged/tests/`.

use std::collections::VecDeque;
use std::convert::Infallible;
use std::error::Error as _;
use std::fmt;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, Mutex};

use hiss::curve::mlkem::{MlKem768PrivateKey, MlKem1024PrivateKey, MlKem1024PublicKey};
use hiss::noise::{AesGcm, Claimed, HandshakeError, KemCurve, MlKem768, MlKem1024, Sha512};
use hiss::provider::{
    CryptoKeyProvider, EphemeralOnly, Hedged, HedgedKem, HedgedKemError, HedgedSeed, KemProvider,
    SharedKem, SharedKemStatic,
};
use hiss::psk::Psk;
use hiss::rand_core::UnwrapErr;
use rand::rngs::{StdRng, SysRng};
use rand::{SeedableRng, TryCryptoRng, TryRng};

const PRO: &[u8] = b"hiss hedged";
const TS: [u8; 12] = *b"timestamp-12";

hiss::noise! {
    pub PqIKpsk1 as "pqIKpsk1"<MlKem1024, AesGcm, Sha512> {
        <- s
        ...
        -> skem, e, s, psk [12]
        <- ekem, skem
    }
}
hiss::noise! {
    pub PqIKpsk1S as "pqIKpsk1"<MlKem768, AesGcm, Sha512> {
        <- s
        ...
        -> skem, e, s, psk [12]
        <- ekem, skem
    }
}
hiss::noise! {
    pub PqIK as "pqIK"<MlKem1024, AesGcm, Sha512> {
        <- s
        ...
        -> skem, e, s [8]
        <- ekem, skem [8]
    }
}
hiss::noise! {
    pub PqXX as "pqXX"<MlKem1024, AesGcm, Sha512> {
        -> e [8]
        <- ekem, s [8]
        -> skem, s [8]
        <- skem [8]
    }
}

fn static_key(seed: u64) -> MlKem1024PrivateKey {
    MlKem1024PrivateKey::generate(StdRng::seed_from_u64(seed)).unwrap()
}

fn static_key_768(seed: u64) -> MlKem768PrivateKey {
    MlKem768PrivateKey::generate(StdRng::seed_from_u64(seed)).unwrap()
}

fn psk() -> Psk {
    Psk::from_bytes([0x5a; 32])
}

fn seed(byte: u8) -> HedgedSeed {
    HedgedSeed::from_bytes(&[byte; 32]).unwrap()
}

fn plain(seed: u64) -> EphemeralOnly<StdRng> {
    EphemeralOnly::new(StdRng::seed_from_u64(seed))
}

/// The software provider over the generator alone, over the system source.
fn alone(s: &HedgedSeed) -> EphemeralOnly<Hedged<UnwrapErr<SysRng>>> {
    EphemeralOnly::new(Hedged::new(s, UnwrapErr(SysRng)))
}

/// The wrapper over the same.
fn wrapped(s: &HedgedSeed) -> HedgedKem<EphemeralOnly<Hedged<UnwrapErr<SysRng>>>> {
    HedgedKem::new(Hedged::new(s, UnwrapErr(SysRng)), EphemeralOnly::new)
}

/// Every request a generator was asked, by method and size.
type Log = Arc<Mutex<Vec<(&'static str, usize)>>>;

/// Logs every request to `inner`.
struct Logged<G> {
    inner: G,
    log: Log,
}

impl<G: TryRng> TryRng for Logged<G> {
    type Error = G::Error;
    fn try_next_u32(&mut self) -> Result<u32, G::Error> {
        self.log.lock().unwrap().push(("next_u32", 4));
        self.inner.try_next_u32()
    }
    fn try_next_u64(&mut self) -> Result<u64, G::Error> {
        self.log.lock().unwrap().push(("next_u64", 8));
        self.inner.try_next_u64()
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), G::Error> {
        self.log.lock().unwrap().push(("fill_bytes", dst.len()));
        self.inner.try_fill_bytes(dst)
    }
}

impl<G: TryCryptoRng> TryCryptoRng for Logged<G> {}

fn logged<G>(inner: G, log: &Log) -> Logged<G> {
    Logged {
        inner,
        log: Arc::clone(log),
    }
}

/// pqIKpsk1 end to end, one-shot or staged, with a first record confirmed.
fn ikpsk1<PI, PR>(pi: PI, pr: PR, i_s: PI::PrivateKey, r_s: PR::PrivateKey, staged: bool)
where
    PI: KemProvider<MlKem1024>,
    PR: KemProvider<MlKem1024>,
{
    let r_pub = pr.public_key(&r_s).expect("the responder's public key");
    let (m1, ini) = PqIKpsk1::initiator(pi, PRO, r_pub)
        .write_message_1(i_s, &psk(), &TS)
        .unwrap();
    let rsp = PqIKpsk1::responder(pr, PRO, r_s).unwrap();
    let (_p1, rs2): (Claimed<[u8; 12]>, _) = if staged {
        let (_claimed, mid) = rsp.read_message_1_intro(&m1).unwrap();
        mid.complete(&psk()).unwrap()
    } else {
        rsp.read_message_1(&m1, &psk()).unwrap()
    };
    let (m2, pending) = rs2.write_message_2().unwrap();
    let mut it = ini.read_message_2(&m2).unwrap();
    let mut wire = [0u8; 64];
    let n = it.send(b"confirm", &mut wire).unwrap();
    let mut out = [0u8; 64];
    let (len, _transport) = pending.confirm(&wire[..n], &mut out).ok().unwrap();
    assert_eq!(&out[..len], b"confirm");
}

/// Both mechanisms, both sides, one-shot and staged, both parameter sets:
/// pqIK, pqIKpsk1 and pqXX complete over the generator alone and over the
/// wrapper.
#[test]
fn runs_pqik_pqikpsk1_pqxx() {
    let s = seed(9);
    for staged in [false, true] {
        ikpsk1(alone(&s), alone(&s), static_key(11), static_key(12), staged);
        ikpsk1(
            wrapped(&s),
            wrapped(&s),
            static_key(11),
            static_key(12),
            staged,
        );
        ikpsk1(
            wrapped(&s),
            plain(20),
            static_key(11),
            static_key(12),
            staged,
        );
        ikpsk1(
            plain(10),
            wrapped(&s),
            static_key(11),
            static_key(12),
            staged,
        );
    }

    // pqIKpsk1 over ML-KEM-768, the wrapper on both sides.
    let r_s = static_key_768(12);
    let (m1, ini) = PqIKpsk1S::initiator(wrapped(&s), PRO, r_s.public_key().clone())
        .write_message_1(static_key_768(11), &psk(), &TS)
        .unwrap();
    let (_, rs2) = PqIKpsk1S::responder(wrapped(&s), PRO, r_s)
        .unwrap()
        .read_message_1(&m1, &psk())
        .unwrap();
    let (m2, _pending) = rs2.write_message_2().unwrap();
    assert!(ini.read_message_2(&m2).is_ok());

    // pqIK and pqXX, the wrapper on both sides.
    let r_s = static_key(12);
    let (m1, ini) = PqIK::initiator(wrapped(&s), PRO, r_s.public_key().clone())
        .write_message_1(static_key(11), &[1u8; 8])
        .unwrap();
    let (_, r) = PqIK::responder(wrapped(&s), PRO, r_s)
        .unwrap()
        .read_message_1_with(&m1, |_claimed| Ok(()))
        .unwrap();
    let (m2, _pending) = r.write_message_2(&[2u8; 8]).unwrap();
    assert!(ini.read_message_2(&m2).is_ok());

    let (m1, i) = PqXX::initiator(wrapped(&s), PRO)
        .write_message_1(&[1u8; 8])
        .unwrap();
    let (_, r) = PqXX::responder(wrapped(&s), PRO)
        .read_message_1(&m1)
        .unwrap();
    let (m2, r) = r.write_message_2(static_key(12), &[2u8; 8]).unwrap();
    let (_, i) = i.read_message_2(&m2).ok().unwrap();
    let (m3, i) = i.write_message_3(static_key(11), &[3u8; 8]).unwrap();
    let (_, r) = r.read_message_3(&m3).ok().unwrap();
    let (m4, _r) = r.write_message_4(&[4u8; 8]).unwrap();
    assert!(i.read_message_4(&m4).is_ok());
}

/// A logging generator between the wrapper and the inner provider sees the
/// same requests, in the same sizes and order, as one under the inner
/// provider without the wrapper: three 32-byte fills for the initiator,
/// two for the responder. The generator reads 32 bytes of its source per
/// coin and nothing else.
#[test]
fn draw_order_unchanged_for_the_wrapped_provider() {
    let s = seed(9);
    let run = |wrap: bool| {
        let (ci, cr, ei, er) = (
            Log::default(),
            Log::default(),
            Log::default(),
            Log::default(),
        );
        let gi = Hedged::new(&s, logged(StdRng::seed_from_u64(10), &ei));
        let gr = Hedged::new(&s, logged(StdRng::seed_from_u64(20), &er));
        if wrap {
            let (ci2, cr2) = (Arc::clone(&ci), Arc::clone(&cr));
            ikpsk1(
                HedgedKem::new(gi, move |g| EphemeralOnly::new(logged(g, &ci2))),
                HedgedKem::new(gr, move |g| EphemeralOnly::new(logged(g, &cr2))),
                static_key(11),
                static_key(12),
                false,
            );
        } else {
            ikpsk1(
                EphemeralOnly::new(logged(gi, &ci)),
                EphemeralOnly::new(logged(gr, &cr)),
                static_key(11),
                static_key(12),
                false,
            );
        }
        let take = |l: &Log| l.lock().unwrap().clone();
        (take(&ci), take(&cr), take(&ei), take(&er))
    };
    let three = vec![("fill_bytes", 32); 3];
    let two = vec![("fill_bytes", 32); 2];
    for wrap in [false, true] {
        let (ci, cr, ei, er) = run(wrap);
        assert_eq!(
            (&ci, &cr),
            (&three, &two),
            "the inner provider's requests, wrapper: {wrap}"
        );
        assert_eq!(
            (&ei, &er),
            (&three, &two),
            "the source's reads, wrapper: {wrap}"
        );
    }
}

/// An inner provider that does not draw from the generator it was given.
struct Deaf(EphemeralOnly<StdRng>);

impl CryptoKeyProvider<MlKem1024> for Deaf {
    type Error = hiss::curve::mlkem::Error;
    type PrivateKey = MlKem1024PrivateKey;
    fn public_key(&self, key: &MlKem1024PrivateKey) -> Result<MlKem1024PublicKey, Self::Error> {
        CryptoKeyProvider::<MlKem1024>::public_key(&self.0, key)
    }
    fn generate_static_key(&mut self) -> Result<MlKem1024PrivateKey, Self::Error> {
        CryptoKeyProvider::<MlKem1024>::generate_static_key(&mut self.0)
    }
    fn generate_ephemeral_key(&mut self) -> Result<MlKem1024PrivateKey, Self::Error> {
        CryptoKeyProvider::<MlKem1024>::generate_ephemeral_key(&mut self.0)
    }
}

impl KemProvider<MlKem1024> for Deaf {
    fn encapsulate(
        &mut self,
        peer: &MlKem1024PublicKey,
    ) -> Result<
        (
            <MlKem1024 as KemCurve>::Ciphertext,
            <MlKem1024 as KemCurve>::SharedSecret,
        ),
        Self::Error,
    > {
        KemProvider::<MlKem1024>::encapsulate(&mut self.0, peer)
    }
    fn decapsulate(
        &self,
        key: &MlKem1024PrivateKey,
        ct: &<MlKem1024 as KemCurve>::Ciphertext,
    ) -> Result<<MlKem1024 as KemCurve>::SharedSecret, Self::Error> {
        KemProvider::<MlKem1024>::decapsulate(&self.0, key, ct)
    }
}

/// An inner provider that draws nothing from the linked generator: every
/// encapsulation and ephemeral key generation is `NotBound`, which a
/// handshake reports as `HandshakeError::Crypto`.
#[test]
fn unbound_inner_provider_is_refused() {
    let s = seed(9);
    let deaf = || {
        HedgedKem::new(Hedged::new(&s, StdRng::seed_from_u64(42)), |_unused| {
            Deaf(plain(7))
        })
    };
    let mut p = deaf();
    let peer = static_key(31).public_key().clone();
    assert!(matches!(
        KemProvider::<MlKem1024>::encapsulate(&mut p, &peer),
        Err(HedgedKemError::NotBound)
    ));
    assert!(matches!(
        CryptoKeyProvider::<MlKem1024>::generate_ephemeral_key(&mut p),
        Err(HedgedKemError::NotBound)
    ));
    assert_eq!(
        HedgedKemError::<Infallible>::NotBound.to_string(),
        "the provider inside HedgedKem did not draw what the call needs from its hedged \
         generator; the result was discarded"
    );
    let err = PqIKpsk1::initiator(deaf(), PRO, static_key(12).public_key().clone())
        .write_message_1(static_key(11), &psk(), &TS)
        .err()
        .unwrap();
    assert!(matches!(err, HandshakeError::Crypto(_)), "{err:?}");
}

/// An inner provider that draws `n` bytes from the linked generator during
/// each encapsulation and ephemeral key generation, then answers from a
/// source of its own.
struct Short {
    linked: Hedged<StdRng>,
    n: usize,
    own: EphemeralOnly<StdRng>,
}

impl Short {
    fn draw(&mut self) {
        let mut bytes = vec![0u8; self.n];
        self.linked.try_fill_bytes(&mut bytes).unwrap();
    }
}

impl CryptoKeyProvider<MlKem1024> for Short {
    type Error = hiss::curve::mlkem::Error;
    type PrivateKey = MlKem1024PrivateKey;
    fn public_key(&self, key: &MlKem1024PrivateKey) -> Result<MlKem1024PublicKey, Self::Error> {
        CryptoKeyProvider::<MlKem1024>::public_key(&self.own, key)
    }
    fn generate_static_key(&mut self) -> Result<MlKem1024PrivateKey, Self::Error> {
        CryptoKeyProvider::<MlKem1024>::generate_static_key(&mut self.own)
    }
    fn generate_ephemeral_key(&mut self) -> Result<MlKem1024PrivateKey, Self::Error> {
        self.draw();
        CryptoKeyProvider::<MlKem1024>::generate_ephemeral_key(&mut self.own)
    }
}

impl KemProvider<MlKem1024> for Short {
    fn encapsulate(
        &mut self,
        peer: &MlKem1024PublicKey,
    ) -> Result<
        (
            <MlKem1024 as KemCurve>::Ciphertext,
            <MlKem1024 as KemCurve>::SharedSecret,
        ),
        Self::Error,
    > {
        self.draw();
        KemProvider::<MlKem1024>::encapsulate(&mut self.own, peer)
    }
    fn decapsulate(
        &self,
        key: &MlKem1024PrivateKey,
        ct: &<MlKem1024 as KemCurve>::Ciphertext,
    ) -> Result<<MlKem1024 as KemCurve>::SharedSecret, Self::Error> {
        KemProvider::<MlKem1024>::decapsulate(&self.own, key, ct)
    }
}

/// The check at its boundary, over ML-KEM-1024: an ephemeral key needs its
/// 64-byte seed drawn, an encapsulation 32 bytes. One byte short is
/// `NotBound`; the minimum passes.
#[test]
fn draw_minimum_is_checked_at_its_boundary() {
    let s = seed(9);
    let short = |n: usize| {
        HedgedKem::new(Hedged::new(&s, StdRng::seed_from_u64(42)), |linked| Short {
            linked,
            n,
            own: plain(7),
        })
    };
    let peer = static_key(31).public_key().clone();
    assert!(matches!(
        CryptoKeyProvider::<MlKem1024>::generate_ephemeral_key(&mut short(63)),
        Err(HedgedKemError::NotBound)
    ));
    assert!(CryptoKeyProvider::<MlKem1024>::generate_ephemeral_key(&mut short(64)).is_ok());
    assert!(matches!(
        KemProvider::<MlKem1024>::encapsulate(&mut short(31), &peer),
        Err(HedgedKemError::NotBound)
    ));
    assert!(KemProvider::<MlKem1024>::encapsulate(&mut short(32), &peer).is_ok());
}

/// "A `HedgedKem` wrapped around another `HedgedKem` built on the same
/// generator always fails this check": the generator is linked to the
/// inner wrapper, the last it was given to, so the outer one sees no draw.
/// A static key generation, which has no minimum, is not refused.
#[test]
fn nested_hedged_kem_is_not_bound() {
    let s = seed(9);
    let nested = || {
        HedgedKem::new(Hedged::new(&s, UnwrapErr(SysRng)), |g| {
            HedgedKem::new(g, EphemeralOnly::new)
        })
    };
    let mut p = nested();
    let peer = static_key(31).public_key().clone();
    let peer768 = static_key_768(31).public_key().clone();
    for _ in 0..3 {
        assert!(matches!(
            KemProvider::<MlKem1024>::encapsulate(&mut p, &peer),
            Err(HedgedKemError::NotBound)
        ));
        assert!(matches!(
            CryptoKeyProvider::<MlKem1024>::generate_ephemeral_key(&mut p),
            Err(HedgedKemError::NotBound)
        ));
        assert!(matches!(
            KemProvider::<MlKem768>::encapsulate(&mut p, &peer768),
            Err(HedgedKemError::NotBound)
        ));
        assert!(matches!(
            CryptoKeyProvider::<MlKem768>::generate_ephemeral_key(&mut p),
            Err(HedgedKemError::NotBound)
        ));
    }
    assert!(CryptoKeyProvider::<MlKem1024>::generate_static_key(&mut p).is_ok());

    // pqIKpsk1 over it: an initiator fails at message 1, a responder at
    // message 2, over both parameter sets.
    let r_s = static_key(12);
    let r_pub = r_s.public_key().clone();
    let err = PqIKpsk1::initiator(nested(), PRO, r_pub.clone())
        .write_message_1(static_key(11), &psk(), &TS)
        .err()
        .unwrap();
    assert!(matches!(err, HandshakeError::Crypto(_)), "{err:?}");
    let (m1, _) = PqIKpsk1::initiator(plain(7), PRO, r_pub)
        .write_message_1(static_key(11), &psk(), &TS)
        .unwrap();
    let (_, rs2) = PqIKpsk1::responder(nested(), PRO, r_s)
        .unwrap()
        .read_message_1(&m1, &psk())
        .unwrap();
    assert!(matches!(
        rs2.write_message_2().err().unwrap(),
        HandshakeError::Crypto(_)
    ));

    let r_s = static_key_768(12);
    let r_pub = r_s.public_key().clone();
    let err = PqIKpsk1S::initiator(nested(), PRO, r_pub.clone())
        .write_message_1(static_key_768(11), &psk(), &TS)
        .err()
        .unwrap();
    assert!(matches!(err, HandshakeError::Crypto(_)), "{err:?}");
    let (m1, _) = PqIKpsk1S::initiator(plain(7), PRO, r_pub)
        .write_message_1(static_key_768(11), &psk(), &TS)
        .unwrap();
    let (_, rs2) = PqIKpsk1S::responder(nested(), PRO, r_s)
        .unwrap()
        .read_message_1(&m1, &psk())
        .unwrap();
    assert!(matches!(
        rs2.write_message_2().err().unwrap(),
        HandshakeError::Crypto(_)
    ));
}

#[derive(Debug, PartialEq, Eq)]
struct Broken;

impl fmt::Display for Broken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("inner provider is broken")
    }
}

impl std::error::Error for Broken {}

/// An inner provider with an error type of its own, whose encapsulation fails.
struct Fails(EphemeralOnly<StdRng>);

impl CryptoKeyProvider<MlKem1024> for Fails {
    type Error = Broken;
    type PrivateKey = MlKem1024PrivateKey;
    fn public_key(&self, key: &MlKem1024PrivateKey) -> Result<MlKem1024PublicKey, Broken> {
        Ok(key.public_key().clone())
    }
    fn generate_static_key(&mut self) -> Result<MlKem1024PrivateKey, Broken> {
        CryptoKeyProvider::<MlKem1024>::generate_static_key(&mut self.0).map_err(|_| Broken)
    }
    fn generate_ephemeral_key(&mut self) -> Result<MlKem1024PrivateKey, Broken> {
        CryptoKeyProvider::<MlKem1024>::generate_ephemeral_key(&mut self.0).map_err(|_| Broken)
    }
}

impl KemProvider<MlKem1024> for Fails {
    fn encapsulate(
        &mut self,
        _peer: &MlKem1024PublicKey,
    ) -> Result<
        (
            <MlKem1024 as KemCurve>::Ciphertext,
            <MlKem1024 as KemCurve>::SharedSecret,
        ),
        Broken,
    > {
        Err(Broken)
    }
    fn decapsulate(
        &self,
        key: &MlKem1024PrivateKey,
        ct: &<MlKem1024 as KemCurve>::Ciphertext,
    ) -> Result<<MlKem1024 as KemCurve>::SharedSecret, Broken> {
        KemProvider::<MlKem1024>::decapsulate(&self.0, key, ct).map_err(|_| Broken)
    }
}

/// Both routes to the inner provider's error under the wrapper: downcast
/// the source to `HedgedKemError<E>` and match `Provider`, or follow the
/// source's own `source()`. A reporter walking the chain prints the inner
/// message once.
#[test]
fn inner_error_is_reachable() {
    let s = seed(9);
    let p = HedgedKem::new(Hedged::new(&s, StdRng::seed_from_u64(42)), |_g| {
        Fails(plain(7))
    });
    let err = PqIKpsk1::initiator(p, PRO, static_key(12).public_key().clone())
        .write_message_1(static_key(11), &psk(), &TS)
        .err()
        .unwrap();
    let HandshakeError::Crypto(src) = &err else {
        panic!("{err:?}")
    };
    assert!(
        src.downcast_ref::<Broken>().is_none(),
        "the direct source is the wrapper's error"
    );
    assert!(matches!(
        src.downcast_ref::<HedgedKemError<Broken>>(),
        Some(HedgedKemError::Provider(Broken))
    ));
    assert_eq!(src.to_string(), "the provider inside HedgedKem failed");
    assert!(
        src.source()
            .and_then(|e| e.downcast_ref::<Broken>())
            .is_some()
    );
    let mut chain = vec![err.to_string()];
    let mut next = err.source();
    while let Some(e) = next {
        chain.push(e.to_string());
        next = e.source();
    }
    let inner = chain
        .iter()
        .filter(|line| line.contains("inner provider is broken"))
        .count();
    assert_eq!(inner, 1, "{chain:?}");
}

/// `SharedKem` in either nesting, the statics shared through handles.
#[test]
fn composes_with_shared_kem() {
    let s = seed(9);
    let owner_i = SharedKemStatic::new(static_key(11));
    let owner_r = SharedKemStatic::new(static_key(12));
    for staged in [false, true] {
        // The wrapper outside: HedgedKem<SharedKem<EphemeralOnly<Hedged<_>>>>.
        let outside = || {
            HedgedKem::new(Hedged::new(&s, UnwrapErr(SysRng)), |g| {
                SharedKem::new(EphemeralOnly::new(g))
            })
        };
        ikpsk1(
            outside(),
            outside(),
            owner_i.handle(),
            owner_r.handle(),
            staged,
        );
        // The wrapper inside: SharedKem<HedgedKem<EphemeralOnly<Hedged<_>>>>.
        let inside = || SharedKem::new(wrapped(&s));
        ikpsk1(
            inside(),
            inside(),
            owner_i.handle(),
            owner_r.handle(),
            staged,
        );
    }
}

#[derive(Debug)]
struct Dry;

impl fmt::Display for Dry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("entropy source failed: test source is dry")
    }
}

impl std::error::Error for Dry {}

/// A source that succeeds for `ok` reads, then fails.
struct Failing {
    ok: u32,
}

impl TryRng for Failing {
    type Error = Dry;
    fn try_next_u32(&mut self) -> Result<u32, Dry> {
        Err(Dry)
    }
    fn try_next_u64(&mut self) -> Result<u64, Dry> {
        Err(Dry)
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Dry> {
        if self.ok == 0 {
            return Err(Dry);
        }
        self.ok -= 1;
        dst.fill(0xEE);
        Ok(())
    }
}

impl TryCryptoRng for Failing {}

/// Under `UnwrapErr`, a failing source is a panic that unwinds through the
/// handshake call, and its payload carries the source's own message.
#[test]
fn entropy_failure_panics_under_unwrap_err() {
    let s = seed(9);
    for ok in [0, 1] {
        let p = EphemeralOnly::new(UnwrapErr(Hedged::new(&s, Failing { ok })));
        let w = HedgedKem::new(
            Hedged::new(&s, UnwrapErr(Failing { ok })),
            EphemeralOnly::new,
        );
        let r_pub = static_key(12).public_key().clone();
        let outcomes = [
            catch_unwind(AssertUnwindSafe(|| {
                let _ = PqIKpsk1::initiator(p, PRO, r_pub.clone()).write_message_1(
                    static_key(11),
                    &psk(),
                    &TS,
                );
            })),
            catch_unwind(AssertUnwindSafe(|| {
                let _ =
                    PqIKpsk1::initiator(w, PRO, r_pub).write_message_1(static_key(11), &psk(), &TS);
            })),
        ];
        for outcome in outcomes {
            let payload = outcome.expect_err("the draw panics");
            let text = payload
                .downcast_ref::<String>()
                .cloned()
                .or_else(|| payload.downcast_ref::<&str>().map(|s| (*s).to_owned()))
                .unwrap_or_default();
            assert!(
                text.contains("entropy source failed: test source is dry"),
                "{text}"
            );
        }
    }
}

/// The same scripted source gives other messages through the generator
/// than directly, so the hardened path has its own lock.
#[test]
fn hedged_bytes_differ_from_plain() {
    let s = seed(9);
    let r_pub = static_key(12).public_key().clone();
    let msg = |hedge: bool| {
        let src = Script((0..3u8).map(|i| [0x40 + i; 32]).collect());
        if hedge {
            let p = EphemeralOnly::new(Hedged::new(&s, src));
            PqIKpsk1::initiator(p, PRO, r_pub.clone())
                .write_message_1(static_key(11), &psk(), &TS)
                .unwrap()
                .0
                .to_vec()
        } else {
            PqIKpsk1::initiator(EphemeralOnly::new(src), PRO, r_pub.clone())
                .write_message_1(static_key(11), &psk(), &TS)
                .unwrap()
                .0
                .to_vec()
        }
    };
    let (a, b) = (msg(false), msg(true));
    assert_eq!(
        a,
        msg(false),
        "the plain path is deterministic over the script"
    );
    assert_ne!(a[..1568], b[..1568], "another skem ciphertext");
    assert_ne!(a[1568..3136], b[1568..3136], "another ephemeral");
}

/// Returns scripted 32-byte reads, in order.
struct Script(VecDeque<[u8; 32]>);

impl TryRng for Script {
    type Error = Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        unreachable!("only 32-byte fills are made")
    }
    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        unreachable!("only 32-byte fills are made")
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        dst.copy_from_slice(&self.0.pop_front().expect("script exhausted"));
        Ok(())
    }
}

impl TryCryptoRng for Script {}
