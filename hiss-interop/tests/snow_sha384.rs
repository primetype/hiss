//! **Live** hiss↔`snow` interop over SHA-384, which snow does not ship.
//!
//! snow's name parser refuses `SHA384`. The adapter in
//! `tests/snow_adapter/` puts RustCrypto `sha2::Sha384` behind snow's `Hash`
//! trait, with the name `SHA384`, HASHLEN 48 and BLOCKLEN 128, and builds
//! snow's `NoiseParams` by hand; snow's own `InitializeSymmetric`, HMAC,
//! HKDF and cipher-key truncation then run over it. Those three choices are
//! hiss's, so agreement here is agreement with snow given the same choices,
//! driven outside the surface snow supports, not conformance.
//!
//! Four interop runs, each checking equal 48-byte handshake hashes and
//! transport: both ways for `XX` in both role assignments and `IKpsk1`
//! (HKDF-3) over X25519, hiss to snow for the one-way `N` over P-256. Three
//! guards: snow still refuses the name (the day it parses it, the adapter
//! can go), RFC 4231 cases 1 to 5 through snow's own HMAC over the adapter,
//! and a negative control against snow over SHA-512.

mod snow_adapter;

use hiss::noise::{ChaChaPoly, Curve, P256, Sha384, X25519};
use hiss::provider::{EphemeralOnly, ProviderExt};
use hiss::psk::Psk;
use rand::rngs::StdRng;
use snow::types::Hash as _;

hiss::noise! { pub XX<X25519, ChaChaPoly, Sha384>     { -> e <- e, ee, s, es -> s, se } }
hiss::noise! { pub IKpsk1<X25519, ChaChaPoly, Sha384> { <- s ... -> e, es, s, ss, psk <- e, ee, se } }

mod p256 {
    use super::*;
    hiss::noise! { pub N<P256, ChaChaPoly, Sha384> { <- s ... -> e, es } }
}

/// Mixed in by both parties: a mismatch fails the handshake.
const PROLOGUE: &[u8] = b"hiss-interop sha384";

/// The pre-shared key `IKpsk1` uses on both sides.
const PSK: [u8; 32] = [0x55; 32];

/// Transport messages per direction: past nonce 0 in every shape.
const TRANSPORT_ROUNDS: u8 = 4;

fn provider() -> EphemeralOnly<StdRng> {
    EphemeralOnly::new(rand::make_rng::<StdRng>())
}

/// snow's builder for `Noise_<pattern>_<dh>_ChaChaPoly_SHA384`, through the
/// adapter, with the shared prologue.
fn snow_builder(pattern: &str, dh: &str) -> snow::Builder<'static> {
    snow_adapter::builder(&format!("Noise_{pattern}_{dh}_ChaChaPoly_SHA384"))
        .prologue(PROLOGUE)
        .unwrap()
}

/// A hiss X25519 static, plus its public key as raw bytes for snow.
fn hiss_x25519_static() -> (hiss::curve::x25519::SoftwareX25519PrivateKey, Vec<u8>) {
    let mut p = provider();
    let sk = p.generate::<X25519>().unwrap();
    let pk = p.public(&sk).unwrap().as_ref().to_vec();
    (sk, pk)
}

fn exact<const N: usize>(b: &[u8]) -> &[u8; N] {
    b.try_into().expect("message width")
}

/// Both directions, interleaved, [`TRANSPORT_ROUNDS`] each.
fn round_trip<P: hiss::noise::Protocol>(
    hiss_t: &mut hiss::noise::Transport<P>,
    snow_t: &mut snow::TransportState,
    label: &str,
) {
    for i in 0..TRANSPORT_ROUNDS {
        let plain = [i.wrapping_add(1); 24];
        let mut ct = [0u8; 128];
        let n = hiss_t.send(&plain, &mut ct).unwrap();
        let mut got = [0u8; 128];
        let m = snow_t
            .read_message(&ct[..n], &mut got)
            .unwrap_or_else(|e| panic!("{label}: snow rejected hiss record {i}: {e}"));
        assert_eq!(&got[..m], &plain[..], "{label}: hiss→snow record {i}");

        let plain = [i.wrapping_add(0x40); 24];
        let n = snow_t.write_message(&plain, &mut ct).unwrap();
        let m = hiss_t
            .receive(&ct[..n], &mut got)
            .unwrap_or_else(|e| panic!("{label}: hiss rejected snow record {i}: {e:?}"));
        assert_eq!(&got[..m], &plain[..], "{label}: snow→hiss record {i}");
    }
}

// ── Guards ──────────────────────────────────────────────────────────

/// snow's parser still refuses `SHA384`, which is why the adapter builds
/// `NoiseParams` by hand. Red the day snow parses it: the day the adapter
/// can go.
#[test]
fn snow_refuses_the_name_sha384() {
    for name in [
        "Noise_XX_25519_ChaChaPoly_SHA384",
        "Noise_N_P256_ChaChaPoly_SHA384",
    ] {
        assert!(
            name.parse::<snow::params::NoiseParams>().is_err(),
            "snow now parses {name}"
        );
    }
    // The same names over SHA512 parse: the adapter's starting point.
    assert!(
        "Noise_XX_25519_ChaChaPoly_SHA512"
            .parse::<snow::params::NoiseParams>()
            .is_ok()
    );
}

/// snow's own HMAC (`Hash::hmac`) over [`snow_adapter::SnowSha384`] gives
/// RFC 4231's HMAC-SHA-384 values (§4, cases 1 to 5; case 5 compared on its
/// first 16 bytes). Cases 6 and 7 use 131-byte keys, longer than the block,
/// which snow's HMAC does not accept (`assert!(key.len() <= block_len)`).
/// This checks the adapter against the standard with no hiss code involved.
#[test]
fn snow_hmac_over_the_sha384_adapter_matches_rfc4231() {
    let cases: [(u8, Vec<u8>, Vec<u8>, &str); 5] = [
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
    ];
    let mut h = snow_adapter::SnowSha384::default();
    assert_eq!((h.hash_len(), h.block_len()), (48, 128));
    for (n, key, data, want) in cases {
        // snow's buffers are MAXHASHLEN (64) bytes: the adapter writes 48.
        let mut out = [0u8; 64];
        h.hmac(&key, &data, &mut out);
        assert_eq!(
            hex::encode(&out[..want.len() / 2]),
            want,
            "RFC 4231 case {n}"
        );
        assert_eq!(out[48..], [0u8; 16], "case {n}: bytes past 48 written");
    }
}

/// hiss over `Sha384` against snow over its own SHA-512 (another hash under
/// another name): hiss refuses snow's second message.
#[test]
fn negative_control_hiss_sha384_against_snow_sha512() {
    let name: snow::params::NoiseParams = "Noise_XX_25519_ChaChaPoly_SHA512".parse().unwrap();
    let kp = snow::Builder::new(name.clone()).generate_keypair().unwrap();
    let mut snow_hs = snow::Builder::new(name)
        .prologue(PROLOGUE)
        .unwrap()
        .local_private_key(&kp.private)
        .unwrap()
        .build_responder()
        .unwrap();
    let (msg1, hiss_hs) = XX::initiator(provider(), PROLOGUE)
        .write_message_1()
        .unwrap();
    let mut buf = [0u8; 1024];
    snow_hs.read_message(&msg1, &mut buf).unwrap();
    let mut msg2 = [0u8; 1024];
    let n = snow_hs.write_message(&[], &mut msg2).unwrap();
    assert!(
        hiss_hs.read_message_2(exact(&msg2[..n])).is_err(),
        "hiss Sha384 read snow SHA-512's message 2"
    );
}

// ── Interop ─────────────────────────────────────────────────────────

#[test]
fn xx_hiss_initiator_snow_responder_sha384() {
    let (hiss_sk, hiss_pub) = hiss_x25519_static();
    let kp = snow_builder("XX", "25519").generate_keypair().unwrap();
    let mut snow_hs = snow_builder("XX", "25519")
        .local_private_key(&kp.private)
        .unwrap()
        .build_responder()
        .unwrap();

    let (msg1, hiss_hs) = XX::initiator(provider(), PROLOGUE)
        .write_message_1()
        .unwrap();
    let mut buf = [0u8; 1024];
    snow_hs
        .read_message(&msg1, &mut buf)
        .expect("snow reads msg1");
    let mut msg2 = [0u8; 1024];
    let n = snow_hs.write_message(&[], &mut msg2).unwrap();
    let hiss_hs = hiss_hs
        .read_message_2(exact(&msg2[..n]))
        .expect("hiss reads snow's msg2");
    assert_eq!(hiss_hs.remote_static().as_bytes(), kp.public.as_slice());
    let (msg3, mut hiss_t) = hiss_hs.write_message_3(hiss_sk).unwrap();
    snow_hs
        .read_message(&msg3, &mut buf)
        .expect("snow reads msg3");
    assert_eq!(snow_hs.get_remote_static(), Some(hiss_pub.as_slice()));

    assert_eq!(snow_hs.get_handshake_hash().len(), 48);
    assert_eq!(hiss_t.session_id().as_ref(), snow_hs.get_handshake_hash());
    let mut snow_t = snow_hs.into_transport_mode().unwrap();
    round_trip(&mut hiss_t, &mut snow_t, "XX hiss-I");
}

#[test]
fn xx_snow_initiator_hiss_responder_sha384() {
    let (hiss_sk, hiss_pub) = hiss_x25519_static();
    let kp = snow_builder("XX", "25519").generate_keypair().unwrap();
    let mut snow_hs = snow_builder("XX", "25519")
        .local_private_key(&kp.private)
        .unwrap()
        .build_initiator()
        .unwrap();

    let mut msg1 = [0u8; 1024];
    let n = snow_hs.write_message(&[], &mut msg1).unwrap();
    let hiss_hs = XX::responder(provider(), PROLOGUE)
        .read_message_1(exact(&msg1[..n]))
        .expect("hiss reads snow's msg1");
    let (msg2, hiss_hs) = hiss_hs.write_message_2(hiss_sk).unwrap();
    let mut buf = [0u8; 1024];
    snow_hs
        .read_message(&msg2, &mut buf)
        .expect("snow reads msg2");
    assert_eq!(snow_hs.get_remote_static(), Some(hiss_pub.as_slice()));
    let mut msg3 = [0u8; 1024];
    let n = snow_hs.write_message(&[], &mut msg3).unwrap();
    let mut hiss_t = hiss_hs
        .read_message_3(exact(&msg3[..n]))
        .expect("hiss reads snow's msg3");
    assert_eq!(
        hiss_t.remote_static().unwrap().as_bytes(),
        kp.public.as_slice()
    );

    assert_eq!(snow_hs.get_handshake_hash().len(), 48);
    assert_eq!(hiss_t.session_id().as_ref(), snow_hs.get_handshake_hash());
    let mut snow_t = snow_hs.into_transport_mode().unwrap();
    round_trip(&mut hiss_t, &mut snow_t, "XX snow-I");
}

#[test]
fn ikpsk1_hiss_initiator_snow_responder_sha384() {
    let (hiss_sk, hiss_pub) = hiss_x25519_static();
    let kp = snow_builder("IKpsk1", "25519").generate_keypair().unwrap();
    let resp_pub = <X25519 as Curve>::public_key_from_bytes(&kp.public).unwrap();
    let mut snow_hs = snow_builder("IKpsk1", "25519")
        .local_private_key(&kp.private)
        .unwrap()
        .psk(1, &PSK)
        .unwrap()
        .build_responder()
        .unwrap();

    let (msg1, hiss_hs) = IKpsk1::initiator(provider(), PROLOGUE, resp_pub)
        .write_message_1(hiss_sk, &Psk::from_bytes(PSK))
        .unwrap();
    let mut buf = [0u8; 1024];
    snow_hs
        .read_message(&msg1, &mut buf)
        .expect("snow reads hiss's msg1");
    assert_eq!(snow_hs.get_remote_static(), Some(hiss_pub.as_slice()));
    let mut msg2 = [0u8; 1024];
    let n = snow_hs.write_message(&[], &mut msg2).unwrap();
    let mut hiss_t = hiss_hs
        .read_message_2(exact(&msg2[..n]))
        .expect("hiss reads snow's msg2");

    assert_eq!(snow_hs.get_handshake_hash().len(), 48);
    assert_eq!(hiss_t.session_id().as_ref(), snow_hs.get_handshake_hash());
    let mut snow_t = snow_hs.into_transport_mode().unwrap();
    round_trip(&mut hiss_t, &mut snow_t, "IKpsk1");
}

/// One-way: hiss writes, snow reads.
#[test]
fn n_p256_hiss_initiator_snow_responder_sha384() {
    let kp = snow_builder("N", "P256").generate_keypair().unwrap();
    let resp_pub = <P256 as Curve>::public_key_from_bytes(&kp.public).unwrap();
    let mut snow_hs = snow_builder("N", "P256")
        .local_private_key(&kp.private)
        .unwrap()
        .build_responder()
        .unwrap();

    let (msg1, mut hiss_t) = p256::N::initiator(provider(), PROLOGUE, resp_pub)
        .write_message_1()
        .unwrap();
    let mut buf = [0u8; 1024];
    snow_hs
        .read_message(&msg1, &mut buf)
        .expect("snow reads hiss's msg1");

    assert_eq!(snow_hs.get_handshake_hash().len(), 48);
    assert_eq!(hiss_t.session_id().as_ref(), snow_hs.get_handshake_hash());
    let mut snow_t = snow_hs.into_transport_mode().unwrap();
    for i in 0..TRANSPORT_ROUNDS {
        let plain = [i.wrapping_add(1); 24];
        let mut ct = [0u8; 128];
        let n = hiss_t.encrypt(&plain, &mut ct).unwrap();
        let mut got = [0u8; 128];
        let m = snow_t
            .read_message(&ct[..n], &mut got)
            .unwrap_or_else(|e| panic!("N: snow rejected hiss record {i}: {e}"));
        assert_eq!(&got[..m], &plain[..], "N: hiss→snow record {i}");
    }
}
