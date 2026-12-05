//! Interoperability tests between our Noise implementation and `snow`.
//!
//! These tests verify that our type-level Noise framework produces
//! byte-compatible handshakes with `snow` — the most widely used
//! Rust Noise library. Both sides use P-256 and ChaCha20-Poly1305,
//! with BLAKE2b everywhere except the six tests at the end, which run the
//! same `XX` exchange over the crate's other three hashes: `xx_sha256_*`
//! and `xx_blake2s_*` at HASHLEN 32, `xx_sha512_*` at 64.
//!
//! Each test runs one side with our implementation and the other
//! with snow, then verifies:
//! 1. The handshake completes successfully
//! 2. Both sides derive the same handshake hash
//! 3. Transport messages can be exchanged bidirectionally
//!
//! Every `noise!` declaration below is named for its Noise pattern — `IK`,
//! `XX`, `Kpsk0` — and not for what the channel is *for*. That is load
//! bearing: the declared identifier becomes `Pattern::NAME`, which forms the
//! protocol name (`Noise_IK_P256_ChaChaPoly_BLAKE2b`) mixed into the initial
//! handshake hash. A descriptive alias like `Channel` yields
//! `Noise_Channel_…`, which is self-consistent — hiss talks to hiss quite
//! happily — and interoperates with nothing. These tests are what catches it.

use hiss::noise::*;
use hiss::provider::EphemeralOnly;
use hiss::provider::ProviderExt;
use hiss::psk::Psk;
use rand::rngs::StdRng;

const PROTOCOL: &str = "Noise_IKpsk1_P256_ChaChaPoly_BLAKE2b";

/// snow writes into a `&mut [u8]` and reports how much it used; the
/// generated readers take a fixed-size array. Narrowing here pins the wire
/// size: if the two implementations disagreed about how long a message is,
/// this is where it would fail — before any crypto runs.
fn exact<const N: usize>(buf: &[u8]) -> &[u8; N] {
    buf.try_into()
        .expect("snow's message length matches the generated wire size")
}

// ── IKpsk1: our initiator ↔ snow responder ──────────────────────

#[test]
fn ikpsk1_hiss_initiator_snow_responder() {
    let mut provider = EphemeralOnly::new(rand::make_rng::<StdRng>());

    // Generate keys for both sides.
    let initiator_static = provider.generate::<P256>().unwrap();
    let _initiator_pub = provider.public(&initiator_static).unwrap();

    let psk = Psk::from_bytes([0xAA; 32]);

    // ── Snow responder setup ─────────────────────────────────
    let snow_responder_builder = snow::Builder::new(PROTOCOL.parse().unwrap());
    let snow_responder_keypair = snow_responder_builder.generate_keypair().unwrap();
    let responder_pub_bytes = &snow_responder_keypair.public;

    // Parse snow's public key into our format.
    let responder_pub = P256::public_key_from_bytes(responder_pub_bytes).unwrap();

    let mut snow_responder = snow_responder_builder
        .local_private_key(&snow_responder_keypair.private)
        .unwrap()
        .psk(1, psk.as_bytes())
        .unwrap()
        .build_responder()
        .unwrap();

    // ── Our initiator setup ──────────────────────────────────
    hiss::noise! {
        pub IKpsk1<P256, ChaChaPoly, Blake2b> { <- s ... -> e, es, s, ss, psk <- e, ee, se }
    }

    // ── Message 1: -> e, es, s, ss, psk (our initiator sends) ──
    let (msg1, i_hs) = IKpsk1::initiator(
        EphemeralOnly::new(rand::make_rng::<StdRng>()),
        &[],
        responder_pub,
    )
    .write_message_1(initiator_static, &psk)
    .unwrap();

    // Snow responder reads msg1.
    let mut buf = [0u8; 256];
    let _len = snow_responder.read_message(&msg1, &mut buf).unwrap();

    // ── Message 2: <- e, ee, se (snow responder sends) ──────
    let mut msg2 = [0u8; 256];
    let msg2_len = snow_responder.write_message(&[], &mut msg2).unwrap();

    // Our initiator reads msg2.
    let mut i_transport = i_hs.read_message_2(exact(&msg2[..msg2_len])).unwrap();

    // Verify handshake hashes match (must check before transport mode).
    assert_eq!(
        i_transport.session_id().as_ref(),
        snow_responder.get_handshake_hash(),
    );

    let mut snow_responder = snow_responder.into_transport_mode().unwrap();

    // ── Transport: bidirectional message exchange ─────────────

    // Our initiator → snow responder.
    let plaintext = b"hello from hiss initiator";
    let mut ct = [0u8; 256];
    let ct_len = i_transport.send(plaintext, &mut ct).unwrap();

    let mut pt = [0u8; 256];
    let pt_len = snow_responder.read_message(&ct[..ct_len], &mut pt).unwrap();
    assert_eq!(&pt[..pt_len], plaintext);

    // Snow responder → our initiator.
    let reply = b"hello from snow responder";
    let mut ct = [0u8; 256];
    let ct_len = snow_responder.write_message(reply, &mut ct).unwrap();

    let mut pt = [0u8; 256];
    let pt_len = i_transport.receive(&ct[..ct_len], &mut pt).unwrap();
    assert_eq!(&pt[..pt_len], reply);
}

// ── IKpsk1: snow initiator ↔ our responder ──────────────────────

#[test]
fn ikpsk1_snow_initiator_hiss_responder() {
    let mut provider = EphemeralOnly::new(rand::make_rng::<StdRng>());

    // Generate keys for our responder.
    let responder_static = provider.generate::<P256>().unwrap();
    let responder_pub = provider.public(&responder_static).unwrap();

    let psk = Psk::from_bytes([0xBB; 32]);

    // ── Snow initiator setup ─────────────────────────────────
    let snow_initiator_builder = snow::Builder::new(PROTOCOL.parse().unwrap());
    let snow_initiator_keypair = snow_initiator_builder.generate_keypair().unwrap();

    let mut snow_initiator = snow_initiator_builder
        .local_private_key(&snow_initiator_keypair.private)
        .unwrap()
        .remote_public_key(responder_pub.to_bytes())
        .unwrap()
        .psk(1, psk.as_bytes())
        .unwrap()
        .build_initiator()
        .unwrap();

    // ── Our responder setup ──────────────────────────────────
    hiss::noise! {
        pub IKpsk1<P256, ChaChaPoly, Blake2b> { <- s ... -> e, es, s, ss, psk <- e, ee, se }
    }

    // ── Message 1: -> e, es, s, ss, psk (snow initiator sends) ──
    let mut msg1 = [0u8; 256];
    let msg1_len = snow_initiator.write_message(&[], &mut msg1).unwrap();

    // Our responder reads msg1.
    let r_hs = IKpsk1::responder(
        EphemeralOnly::new(rand::make_rng::<StdRng>()),
        &[],
        responder_static,
    )
    .unwrap()
    .read_message_1(exact(&msg1[..msg1_len]), &psk)
    .unwrap();

    // Verify revealed initiator public key matches snow's.
    assert_eq!(
        r_hs.remote_static().to_bytes(),
        snow_initiator_keypair.public.as_slice(),
    );

    // ── Message 2: <- e, ee, se (our responder sends) ───────
    let (msg2, mut r_transport) = r_hs.write_message_2().unwrap();

    // Snow initiator reads msg2.
    let mut buf = [0u8; 256];
    let _len = snow_initiator.read_message(&msg2, &mut buf).unwrap();

    // ── Verify: both sides are now in transport mode ─────────
    assert_eq!(
        r_transport.session_id().as_ref(),
        snow_initiator.get_handshake_hash(),
    );

    let mut snow_initiator = snow_initiator.into_transport_mode().unwrap();

    // ── Transport: bidirectional message exchange ─────────────

    // Snow initiator → our responder.
    let plaintext = b"hello from snow initiator";
    let mut ct = [0u8; 256];
    let ct_len = snow_initiator.write_message(plaintext, &mut ct).unwrap();

    let mut pt = [0u8; 256];
    let pt_len = r_transport.receive(&ct[..ct_len], &mut pt).unwrap();
    assert_eq!(&pt[..pt_len], plaintext);

    // Our responder → snow initiator.
    let reply = b"hello from hiss responder";
    let mut ct = [0u8; 256];
    let ct_len = r_transport.send(reply, &mut ct).unwrap();

    let mut pt = [0u8; 256];
    let pt_len = snow_initiator.read_message(&ct[..ct_len], &mut pt).unwrap();
    assert_eq!(&pt[..pt_len], reply);
}

// ── N pattern: our initiator ↔ snow responder ───────────────────

#[test]
fn n_hiss_initiator_snow_responder() {
    let psk_to_seal = Psk::from_bytes([0x42; 32]);

    // Snow generates the responder's static key.
    let snow_builder = snow::Builder::new("Noise_N_P256_ChaChaPoly_BLAKE2b".parse().unwrap());
    let snow_keypair = snow_builder.generate_keypair().unwrap();

    let responder_pub = P256::public_key_from_bytes(&snow_keypair.public).unwrap();

    let mut snow_responder = snow::Builder::new("Noise_N_P256_ChaChaPoly_BLAKE2b".parse().unwrap())
        .local_private_key(&snow_keypair.private)
        .unwrap()
        .build_responder()
        .unwrap();

    // ── Our initiator seals ──────────────────────────────────
    hiss::noise! { pub N<P256, ChaChaPoly, Blake2b> { <- s ... -> e, es } }

    let (msg, mut transport) = N::initiator(
        EphemeralOnly::new(rand::make_rng::<StdRng>()),
        &[],
        responder_pub,
    )
    .write_message_1()
    .unwrap();
    assert_eq!(N::MSG1_SIZE, 81); // 65 (ephemeral) + 16 (payload tag)

    let mut sealed = [0u8; 64]; // 32 + 16 tag
    let sealed_len = transport
        .encrypt(psk_to_seal.as_bytes(), &mut sealed)
        .unwrap();

    // ── Snow responder opens ─────────────────────────────────
    let mut buf = [0u8; 256];
    let _len = snow_responder.read_message(&msg, &mut buf).unwrap();

    let mut snow_responder = snow_responder.into_transport_mode().unwrap();

    let mut opened = [0u8; 256];
    let opened_len = snow_responder
        .read_message(&sealed[..sealed_len], &mut opened)
        .unwrap();

    assert_eq!(opened_len, 32);
    assert_eq!(&opened[..opened_len], psk_to_seal.as_bytes());
}

// ── Kpsk0 pattern: our initiator ↔ snow responder ───────────────

#[test]
fn kpsk0_hiss_initiator_snow_responder() {
    let mut provider = EphemeralOnly::new(rand::make_rng::<StdRng>());

    let alice_static = provider.generate::<P256>().unwrap();
    let alice_pub = provider.public(&alice_static).unwrap();

    let psk = Psk::from_bytes([0x55; 32]);
    let payload: [u8; 32] = [0x42; 32];

    // Snow generates Bob's keys.
    let snow_builder = snow::Builder::new("Noise_Kpsk0_P256_ChaChaPoly_BLAKE2b".parse().unwrap());
    let bob_keypair = snow_builder.generate_keypair().unwrap();
    let bob_pub = P256::public_key_from_bytes(&bob_keypair.public).unwrap();

    let mut snow_responder =
        snow::Builder::new("Noise_Kpsk0_P256_ChaChaPoly_BLAKE2b".parse().unwrap())
            .local_private_key(&bob_keypair.private)
            .unwrap()
            .remote_public_key(alice_pub.to_bytes())
            .unwrap()
            .psk(0, psk.as_bytes())
            .unwrap()
            .build_responder()
            .unwrap();

    // ── Our initiator seals ──────────────────────────────────
    hiss::noise! {
        pub Kpsk0<P256, ChaChaPoly, Blake2b> { -> s <- s ... -> psk, e, es, ss }
    }

    let (msg, mut transport) = Kpsk0::initiator(
        EphemeralOnly::new(rand::make_rng::<StdRng>()),
        &[],
        alice_static,
        bob_pub,
    )
    .unwrap()
    .write_message_1(&psk)
    .unwrap();
    assert_eq!(Kpsk0::MSG1_SIZE, 81); // 65 (ephemeral) + 16 (payload tag)

    let mut sealed = [0u8; 64];
    let sealed_len = transport.encrypt(&payload, &mut sealed).unwrap();

    // ── Snow responder opens ─────────────────────────────────
    let mut buf = [0u8; 256];
    let _len = snow_responder.read_message(&msg, &mut buf).unwrap();

    let mut snow_responder = snow_responder.into_transport_mode().unwrap();

    let mut opened = [0u8; 256];
    let opened_len = snow_responder
        .read_message(&sealed[..sealed_len], &mut opened)
        .unwrap();

    assert_eq!(opened_len, 32);
    assert_eq!(&opened[..opened_len], &payload);
}

// ── N pattern with prologue: our initiator ↔ snow responder ──────

#[test]
fn n_with_prologue_hiss_initiator_snow_responder() {
    let prologue = b"hiss/v1";

    let snow_builder = snow::Builder::new("Noise_N_P256_ChaChaPoly_BLAKE2b".parse().unwrap());
    let snow_keypair = snow_builder.generate_keypair().unwrap();

    let responder_pub = P256::public_key_from_bytes(&snow_keypair.public).unwrap();

    let mut snow_responder = snow::Builder::new("Noise_N_P256_ChaChaPoly_BLAKE2b".parse().unwrap())
        .local_private_key(&snow_keypair.private)
        .unwrap()
        .prologue(prologue)
        .unwrap()
        .build_responder()
        .unwrap();

    // ── Our initiator seals with prologue ───────────────────────
    hiss::noise! { pub N<P256, ChaChaPoly, Blake2b> { <- s ... -> e, es } }

    let (msg, mut transport) = N::initiator(
        EphemeralOnly::new(rand::make_rng::<StdRng>()),
        prologue,
        responder_pub,
    )
    .write_message_1()
    .unwrap();

    let payload = b"sealed with prologue";
    let mut sealed = [0u8; 64];
    let sealed_len = transport.encrypt(payload, &mut sealed).unwrap();

    // ── Snow responder opens ─────────────────────────────────
    let mut buf = [0u8; 256];
    let _len = snow_responder.read_message(&msg, &mut buf).unwrap();

    let mut snow_responder = snow_responder.into_transport_mode().unwrap();

    let mut opened = [0u8; 256];
    let opened_len = snow_responder
        .read_message(&sealed[..sealed_len], &mut opened)
        .unwrap();

    assert_eq!(&opened[..opened_len], payload);
}

// ── IKpsk1 with prologue: both directions ────────────────────────

#[test]
fn ikpsk1_with_prologue_hiss_initiator_snow_responder() {
    let mut provider = EphemeralOnly::new(rand::make_rng::<StdRng>());
    let prologue = b"hiss/v1/ikpsk1";

    let initiator_static = provider.generate::<P256>().unwrap();
    let psk = Psk::from_bytes([0xCC; 32]);

    let snow_responder_builder = snow::Builder::new(PROTOCOL.parse().unwrap());
    let snow_responder_keypair = snow_responder_builder.generate_keypair().unwrap();
    let responder_pub = P256::public_key_from_bytes(&snow_responder_keypair.public).unwrap();

    let mut snow_responder = snow_responder_builder
        .local_private_key(&snow_responder_keypair.private)
        .unwrap()
        .psk(1, psk.as_bytes())
        .unwrap()
        .prologue(prologue)
        .unwrap()
        .build_responder()
        .unwrap();

    hiss::noise! {
        pub IKpsk1<P256, ChaChaPoly, Blake2b> { <- s ... -> e, es, s, ss, psk <- e, ee, se }
    }

    // msg1: -> e, es, s, ss, psk
    let (msg1, i_hs) = IKpsk1::initiator(
        EphemeralOnly::new(rand::make_rng::<StdRng>()),
        prologue,
        responder_pub,
    )
    .write_message_1(initiator_static, &psk)
    .unwrap();
    let mut buf = [0u8; 256];
    snow_responder.read_message(&msg1, &mut buf).unwrap();

    // msg2: <- e, ee, se
    let mut msg2 = [0u8; 256];
    let msg2_len = snow_responder.write_message(&[], &mut msg2).unwrap();
    let mut i_transport = i_hs.read_message_2(exact(&msg2[..msg2_len])).unwrap();

    // Handshake hashes must match.
    assert_eq!(
        i_transport.session_id().as_ref(),
        snow_responder.get_handshake_hash(),
    );

    let mut snow_responder = snow_responder.into_transport_mode().unwrap();

    // Transport round-trip.
    let plaintext = b"prologue interop test";
    let mut ct = [0u8; 256];
    let ct_len = i_transport.send(plaintext, &mut ct).unwrap();
    let mut pt = [0u8; 256];
    let pt_len = snow_responder.read_message(&ct[..ct_len], &mut pt).unwrap();
    assert_eq!(&pt[..pt_len], plaintext);
}

// ── Rekey interop: hiss ↔ snow ─────────────────────────────────

#[test]
fn n_rekey_hiss_initiator_snow_responder() {
    let snow_builder = snow::Builder::new("Noise_N_P256_ChaChaPoly_BLAKE2b".parse().unwrap());
    let snow_keypair = snow_builder.generate_keypair().unwrap();

    let responder_pub = P256::public_key_from_bytes(&snow_keypair.public).unwrap();

    let mut snow_responder = snow::Builder::new("Noise_N_P256_ChaChaPoly_BLAKE2b".parse().unwrap())
        .local_private_key(&snow_keypair.private)
        .unwrap()
        .build_responder()
        .unwrap();

    hiss::noise! { pub N<P256, ChaChaPoly, Blake2b> { <- s ... -> e, es } }

    let (msg, mut transport) = N::initiator(
        EphemeralOnly::new(rand::make_rng::<StdRng>()),
        &[],
        responder_pub,
    )
    .write_message_1()
    .unwrap();

    let mut buf = [0u8; 256];
    snow_responder.read_message(&msg, &mut buf).unwrap();

    let mut snow_responder = snow_responder.into_transport_mode().unwrap();

    // Send a message before rekey.
    let mut ct = [0u8; 256];
    let mut pt = [0u8; 256];
    let ct_len = transport.encrypt(b"before rekey", &mut ct).unwrap();
    let pt_len = snow_responder.read_message(&ct[..ct_len], &mut pt).unwrap();
    assert_eq!(&pt[..pt_len], b"before rekey");

    // Rekey both sides — hiss rekeys send, snow rekeys incoming.
    transport.rekey().unwrap();
    snow_responder.rekey_incoming();

    // Messages after rekey must still be compatible.
    let ct_len = transport.encrypt(b"after rekey", &mut ct).unwrap();
    let pt_len = snow_responder.read_message(&ct[..ct_len], &mut pt).unwrap();
    assert_eq!(&pt[..pt_len], b"after rekey");
}

#[test]
fn ikpsk1_rekey_hiss_initiator_snow_responder() {
    let mut provider = EphemeralOnly::new(rand::make_rng::<StdRng>());

    let initiator_static = provider.generate::<P256>().unwrap();
    let psk = Psk::from_bytes([0xDD; 32]);

    let snow_responder_builder = snow::Builder::new(PROTOCOL.parse().unwrap());
    let snow_responder_keypair = snow_responder_builder.generate_keypair().unwrap();
    let responder_pub = P256::public_key_from_bytes(&snow_responder_keypair.public).unwrap();

    let mut snow_responder = snow_responder_builder
        .local_private_key(&snow_responder_keypair.private)
        .unwrap()
        .psk(1, psk.as_bytes())
        .unwrap()
        .build_responder()
        .unwrap();

    hiss::noise! {
        pub IKpsk1<P256, ChaChaPoly, Blake2b> { <- s ... -> e, es, s, ss, psk <- e, ee, se }
    }

    // Complete handshake.
    // msg1: -> e, es, s, ss, psk
    let (msg1, i_hs) = IKpsk1::initiator(
        EphemeralOnly::new(rand::make_rng::<StdRng>()),
        &[],
        responder_pub,
    )
    .write_message_1(initiator_static, &psk)
    .unwrap();
    let mut buf = [0u8; 256];
    snow_responder.read_message(&msg1, &mut buf).unwrap();

    // msg2: <- e, ee, se
    let mut msg2 = [0u8; 256];
    let msg2_len = snow_responder.write_message(&[], &mut msg2).unwrap();
    let mut i_transport = i_hs.read_message_2(exact(&msg2[..msg2_len])).unwrap();

    let mut snow_responder = snow_responder.into_transport_mode().unwrap();

    // Bidirectional messages before rekey.
    let mut ct = [0u8; 256];
    let mut pt = [0u8; 256];

    let ct_len = i_transport.send(b"pre-rekey i->r", &mut ct).unwrap();
    let pt_len = snow_responder.read_message(&ct[..ct_len], &mut pt).unwrap();
    assert_eq!(&pt[..pt_len], b"pre-rekey i->r");

    let ct_len = snow_responder
        .write_message(b"pre-rekey r->i", &mut ct)
        .unwrap();
    let pt_len = i_transport.receive(&ct[..ct_len], &mut pt).unwrap();
    assert_eq!(&pt[..pt_len], b"pre-rekey r->i");

    // Rekey both sides in both directions.
    i_transport.rekey().unwrap();
    snow_responder.rekey_outgoing();
    snow_responder.rekey_incoming();

    // Bidirectional messages after rekey.
    let ct_len = i_transport.send(b"post-rekey i->r", &mut ct).unwrap();
    let pt_len = snow_responder.read_message(&ct[..ct_len], &mut pt).unwrap();
    assert_eq!(&pt[..pt_len], b"post-rekey i->r");

    let ct_len = snow_responder
        .write_message(b"post-rekey r->i", &mut ct)
        .unwrap();
    let pt_len = i_transport.receive(&ct[..ct_len], &mut pt).unwrap();
    assert_eq!(&pt[..pt_len], b"post-rekey r->i");
}

// ── IK: our initiator ↔ snow responder ──────────────────────────

#[test]
fn ik_hiss_initiator_snow_responder() {
    let mut provider = EphemeralOnly::new(rand::make_rng::<StdRng>());
    let initiator_static = provider.generate::<P256>().unwrap();

    let proto = "Noise_IK_P256_ChaChaPoly_BLAKE2b";

    // ── Snow responder setup ─────────────────────────────────
    let snow_responder_builder = snow::Builder::new(proto.parse().unwrap());
    let snow_responder_keypair = snow_responder_builder.generate_keypair().unwrap();
    let responder_pub = P256::public_key_from_bytes(&snow_responder_keypair.public).unwrap();

    let mut snow_responder = snow_responder_builder
        .local_private_key(&snow_responder_keypair.private)
        .unwrap()
        .build_responder()
        .unwrap();

    // ── Our initiator setup ──────────────────────────────────
    hiss::noise! {
        pub IK<P256, ChaChaPoly, Blake2b> { <- s ... -> e, es, s, ss <- e, ee, se }
    }

    // msg1: -> e, es, s, ss (our initiator sends)
    let (msg1, i_hs) = IK::initiator(
        EphemeralOnly::new(rand::make_rng::<StdRng>()),
        &[],
        responder_pub,
    )
    .write_message_1(initiator_static)
    .unwrap();

    let mut buf = [0u8; 256];
    snow_responder.read_message(&msg1, &mut buf).unwrap();

    // msg2: <- e, ee, se (snow responder sends)
    let mut msg2 = [0u8; 256];
    let msg2_len = snow_responder.write_message(&[], &mut msg2).unwrap();
    let mut i_transport = i_hs.read_message_2(exact(&msg2[..msg2_len])).unwrap();

    assert_eq!(
        i_transport.session_id().as_ref(),
        snow_responder.get_handshake_hash(),
    );

    let mut snow_responder = snow_responder.into_transport_mode().unwrap();

    // Transport: bidirectional exchange.
    let plaintext = b"hello from hiss IK initiator";
    let mut ct = [0u8; 256];
    let ct_len = i_transport.send(plaintext, &mut ct).unwrap();
    let mut pt = [0u8; 256];
    let pt_len = snow_responder.read_message(&ct[..ct_len], &mut pt).unwrap();
    assert_eq!(&pt[..pt_len], plaintext);

    let reply = b"hello from snow IK responder";
    let mut ct = [0u8; 256];
    let ct_len = snow_responder.write_message(reply, &mut ct).unwrap();
    let mut pt = [0u8; 256];
    let pt_len = i_transport.receive(&ct[..ct_len], &mut pt).unwrap();
    assert_eq!(&pt[..pt_len], reply);
}

// ── IK: snow initiator ↔ our responder ──────────────────────────

#[test]
fn ik_snow_initiator_hiss_responder() {
    let mut provider = EphemeralOnly::new(rand::make_rng::<StdRng>());
    let responder_static = provider.generate::<P256>().unwrap();
    let responder_pub = provider.public(&responder_static).unwrap();

    let proto = "Noise_IK_P256_ChaChaPoly_BLAKE2b";

    // ── Snow initiator setup ─────────────────────────────────
    let snow_initiator_builder = snow::Builder::new(proto.parse().unwrap());
    let snow_initiator_keypair = snow_initiator_builder.generate_keypair().unwrap();

    let mut snow_initiator = snow_initiator_builder
        .local_private_key(&snow_initiator_keypair.private)
        .unwrap()
        .remote_public_key(responder_pub.to_bytes())
        .unwrap()
        .build_initiator()
        .unwrap();

    // ── Our responder setup ──────────────────────────────────
    hiss::noise! {
        pub IK<P256, ChaChaPoly, Blake2b> { <- s ... -> e, es, s, ss <- e, ee, se }
    }

    // msg1: -> e, es, s, ss (snow initiator sends)
    let mut msg1 = [0u8; 256];
    let msg1_len = snow_initiator.write_message(&[], &mut msg1).unwrap();

    // Our responder reads msg1.
    let r_hs = IK::responder(
        EphemeralOnly::new(rand::make_rng::<StdRng>()),
        &[],
        responder_static,
    )
    .unwrap()
    .read_message_1(exact(&msg1[..msg1_len]))
    .unwrap();

    // The revealed initiator static must match snow's.
    assert_eq!(
        r_hs.remote_static().to_bytes(),
        snow_initiator_keypair.public.as_slice(),
    );

    // msg2: <- e, ee, se (our responder sends)
    let (msg2, mut r_transport) = r_hs.write_message_2().unwrap();

    let mut buf = [0u8; 256];
    snow_initiator.read_message(&msg2, &mut buf).unwrap();

    assert_eq!(
        r_transport.session_id().as_ref(),
        snow_initiator.get_handshake_hash(),
    );

    let mut snow_initiator = snow_initiator.into_transport_mode().unwrap();

    // Transport: bidirectional exchange.
    let plaintext = b"hello from snow IK initiator";
    let mut ct = [0u8; 256];
    let ct_len = snow_initiator.write_message(plaintext, &mut ct).unwrap();
    let mut pt = [0u8; 256];
    let pt_len = r_transport.receive(&ct[..ct_len], &mut pt).unwrap();
    assert_eq!(&pt[..pt_len], plaintext);

    let reply = b"hello from hiss IK responder";
    let mut ct = [0u8; 256];
    let ct_len = r_transport.send(reply, &mut ct).unwrap();
    let mut pt = [0u8; 256];
    let pt_len = snow_initiator.read_message(&ct[..ct_len], &mut pt).unwrap();
    assert_eq!(&pt[..pt_len], reply);
}

// ── K pattern: our initiator ↔ snow responder ───────────────────

#[test]
fn k_hiss_initiator_snow_responder() {
    let mut provider = EphemeralOnly::new(rand::make_rng::<StdRng>());

    let alice_static = provider.generate::<P256>().unwrap();
    let alice_pub = provider.public(&alice_static).unwrap();

    let payload: [u8; 32] = [0x42; 32];

    // Snow generates Bob's keys.
    let snow_builder = snow::Builder::new("Noise_K_P256_ChaChaPoly_BLAKE2b".parse().unwrap());
    let bob_keypair = snow_builder.generate_keypair().unwrap();
    let bob_pub = P256::public_key_from_bytes(&bob_keypair.public).unwrap();

    let mut snow_responder = snow::Builder::new("Noise_K_P256_ChaChaPoly_BLAKE2b".parse().unwrap())
        .local_private_key(&bob_keypair.private)
        .unwrap()
        .remote_public_key(alice_pub.to_bytes())
        .unwrap()
        .build_responder()
        .unwrap();

    // ── Our initiator seals ──────────────────────────────────
    hiss::noise! { pub K<P256, ChaChaPoly, Blake2b> { -> s <- s ... -> e, es, ss } }

    let (msg, mut transport) = K::initiator(
        EphemeralOnly::new(rand::make_rng::<StdRng>()),
        &[],
        alice_static,
        bob_pub,
    )
    .unwrap()
    .write_message_1()
    .unwrap();
    assert_eq!(K::MSG1_SIZE, 81); // 65 (ephemeral) + 16 (payload tag)

    let mut sealed = [0u8; 64];
    let sealed_len = transport.encrypt(&payload, &mut sealed).unwrap();

    // ── Snow responder opens ─────────────────────────────────
    let mut buf = [0u8; 256];
    let _len = snow_responder.read_message(&msg, &mut buf).unwrap();

    let mut snow_responder = snow_responder.into_transport_mode().unwrap();

    let mut opened = [0u8; 256];
    let opened_len = snow_responder
        .read_message(&sealed[..sealed_len], &mut opened)
        .unwrap();

    assert_eq!(opened_len, 32);
    assert_eq!(&opened[..opened_len], &payload);
}

// ── NK: our initiator ↔ snow responder ──────────────────────────

#[test]
fn nk_hiss_initiator_snow_responder() {
    let proto = "Noise_NK_P256_ChaChaPoly_BLAKE2b";

    // ── Snow responder setup ─────────────────────────────────
    let snow_responder_builder = snow::Builder::new(proto.parse().unwrap());
    let snow_responder_keypair = snow_responder_builder.generate_keypair().unwrap();
    let responder_pub = P256::public_key_from_bytes(&snow_responder_keypair.public).unwrap();

    let mut snow_responder = snow_responder_builder
        .local_private_key(&snow_responder_keypair.private)
        .unwrap()
        .build_responder()
        .unwrap();

    // ── Our initiator setup (anonymous: no static) ───────────
    hiss::noise! { pub NK<P256, ChaChaPoly, Blake2b> { <- s ... -> e, es <- e, ee } }

    // msg1: -> e, es (our initiator sends)
    let (msg1, i_hs) = NK::initiator(
        EphemeralOnly::new(rand::make_rng::<StdRng>()),
        &[],
        responder_pub,
    )
    .write_message_1()
    .unwrap();

    let mut buf = [0u8; 256];
    snow_responder.read_message(&msg1, &mut buf).unwrap();

    // msg2: <- e, ee (snow responder sends)
    let mut msg2 = [0u8; 256];
    let msg2_len = snow_responder.write_message(&[], &mut msg2).unwrap();
    let mut i_transport = i_hs.read_message_2(exact(&msg2[..msg2_len])).unwrap();

    assert_eq!(
        i_transport.session_id().as_ref(),
        snow_responder.get_handshake_hash(),
    );

    let mut snow_responder = snow_responder.into_transport_mode().unwrap();

    // Transport: bidirectional exchange.
    let plaintext = b"hello from hiss NK initiator";
    let mut ct = [0u8; 256];
    let ct_len = i_transport.send(plaintext, &mut ct).unwrap();
    let mut pt = [0u8; 256];
    let pt_len = snow_responder.read_message(&ct[..ct_len], &mut pt).unwrap();
    assert_eq!(&pt[..pt_len], plaintext);

    let reply = b"hello from snow NK responder";
    let mut ct = [0u8; 256];
    let ct_len = snow_responder.write_message(reply, &mut ct).unwrap();
    let mut pt = [0u8; 256];
    let pt_len = i_transport.receive(&ct[..ct_len], &mut pt).unwrap();
    assert_eq!(&pt[..pt_len], reply);
}

// ── NK: snow initiator ↔ our responder ──────────────────────────

#[test]
fn nk_snow_initiator_hiss_responder() {
    let mut provider = EphemeralOnly::new(rand::make_rng::<StdRng>());
    let responder_static = provider.generate::<P256>().unwrap();
    let responder_pub = provider.public(&responder_static).unwrap();

    let proto = "Noise_NK_P256_ChaChaPoly_BLAKE2b";

    // ── Snow initiator setup (anonymous: only knows responder pub) ──
    let snow_initiator_builder = snow::Builder::new(proto.parse().unwrap());

    let mut snow_initiator = snow_initiator_builder
        .remote_public_key(responder_pub.to_bytes())
        .unwrap()
        .build_initiator()
        .unwrap();

    // ── Our responder setup ──────────────────────────────────
    hiss::noise! { pub NK<P256, ChaChaPoly, Blake2b> { <- s ... -> e, es <- e, ee } }

    // msg1: -> e, es (snow initiator sends)
    let mut msg1 = [0u8; 256];
    let msg1_len = snow_initiator.write_message(&[], &mut msg1).unwrap();

    // Our responder reads msg1.
    let r_hs = NK::responder(
        EphemeralOnly::new(rand::make_rng::<StdRng>()),
        &[],
        responder_static,
    )
    .unwrap()
    .read_message_1(exact(&msg1[..msg1_len]))
    .unwrap();

    // msg2: <- e, ee (our responder sends)
    let (msg2, mut r_transport) = r_hs.write_message_2().unwrap();

    let mut buf = [0u8; 256];
    snow_initiator.read_message(&msg2, &mut buf).unwrap();

    assert_eq!(
        r_transport.session_id().as_ref(),
        snow_initiator.get_handshake_hash(),
    );

    let mut snow_initiator = snow_initiator.into_transport_mode().unwrap();

    // Transport: bidirectional exchange.
    let plaintext = b"hello from snow NK initiator";
    let mut ct = [0u8; 256];
    let ct_len = snow_initiator.write_message(plaintext, &mut ct).unwrap();
    let mut pt = [0u8; 256];
    let pt_len = r_transport.receive(&ct[..ct_len], &mut pt).unwrap();
    assert_eq!(&pt[..pt_len], plaintext);

    let reply = b"hello from hiss NK responder";
    let mut ct = [0u8; 256];
    let ct_len = r_transport.send(reply, &mut ct).unwrap();
    let mut pt = [0u8; 256];
    let pt_len = snow_initiator.read_message(&ct[..ct_len], &mut pt).unwrap();
    assert_eq!(&pt[..pt_len], reply);
}

// ── IX: our initiator ↔ snow responder ──────────────────────────

#[test]
fn ix_hiss_initiator_snow_responder() {
    let mut provider = EphemeralOnly::new(rand::make_rng::<StdRng>());
    let initiator_static = provider.generate::<P256>().unwrap();
    let initiator_pub = provider.public(&initiator_static).unwrap();

    let proto = "Noise_IX_P256_ChaChaPoly_BLAKE2b";

    // ── Snow responder setup (no remote static pre-known) ────
    let snow_responder_builder = snow::Builder::new(proto.parse().unwrap());
    let snow_responder_keypair = snow_responder_builder.generate_keypair().unwrap();
    let responder_static_pub = snow_responder_keypair.public.clone();

    let mut snow_responder = snow_responder_builder
        .local_private_key(&snow_responder_keypair.private)
        .unwrap()
        .build_responder()
        .unwrap();

    // ── Our initiator setup (no pre-messages) ────────────────
    hiss::noise! { pub IX<P256, ChaChaPoly, Blake2b> { -> e, s <- e, ee, se, s, es } }

    // msg1: -> e, s (our initiator sends; its static is in the clear)
    let (msg1, i_hs) = IX::initiator(EphemeralOnly::new(rand::make_rng::<StdRng>()), &[])
        .write_message_1(initiator_static)
        .unwrap();

    let mut buf = [0u8; 256];
    snow_responder.read_message(&msg1, &mut buf).unwrap();

    // The static snow received must match ours.
    assert_eq!(
        snow_responder.get_remote_static().unwrap(),
        initiator_pub.to_bytes(),
    );

    // msg2: <- e, ee, se, s, es (snow responder sends)
    let mut msg2 = [0u8; 256];
    let msg2_len = snow_responder.write_message(&[], &mut msg2).unwrap();
    let mut i_transport = i_hs.read_message_2(exact(&msg2[..msg2_len])).unwrap();

    // The revealed responder static must match snow's.
    assert_eq!(
        i_transport.remote_static().unwrap().to_bytes(),
        responder_static_pub.as_slice(),
    );

    assert_eq!(
        i_transport.session_id().as_ref(),
        snow_responder.get_handshake_hash(),
    );

    let mut snow_responder = snow_responder.into_transport_mode().unwrap();

    // Transport: bidirectional exchange.
    let plaintext = b"hello from hiss IX initiator";
    let mut ct = [0u8; 256];
    let ct_len = i_transport.send(plaintext, &mut ct).unwrap();
    let mut pt = [0u8; 256];
    let pt_len = snow_responder.read_message(&ct[..ct_len], &mut pt).unwrap();
    assert_eq!(&pt[..pt_len], plaintext);

    let reply = b"hello from snow IX responder";
    let mut ct = [0u8; 256];
    let ct_len = snow_responder.write_message(reply, &mut ct).unwrap();
    let mut pt = [0u8; 256];
    let pt_len = i_transport.receive(&ct[..ct_len], &mut pt).unwrap();
    assert_eq!(&pt[..pt_len], reply);
}

// ── IX: snow initiator ↔ our responder ──────────────────────────

#[test]
fn ix_snow_initiator_hiss_responder() {
    let mut provider = EphemeralOnly::new(rand::make_rng::<StdRng>());
    let responder_static = provider.generate::<P256>().unwrap();
    let responder_pub = provider.public(&responder_static).unwrap();

    let proto = "Noise_IX_P256_ChaChaPoly_BLAKE2b";

    // ── Snow initiator setup (no remote static pre-known) ────
    let snow_initiator_builder = snow::Builder::new(proto.parse().unwrap());
    let snow_initiator_keypair = snow_initiator_builder.generate_keypair().unwrap();

    let mut snow_initiator = snow_initiator_builder
        .local_private_key(&snow_initiator_keypair.private)
        .unwrap()
        .build_initiator()
        .unwrap();

    // ── Our responder setup (no pre-messages) ────────────────
    hiss::noise! { pub IX<P256, ChaChaPoly, Blake2b> { -> e, s <- e, ee, se, s, es } }

    // msg1: -> e, s (snow initiator sends)
    let mut msg1 = [0u8; 256];
    let msg1_len = snow_initiator.write_message(&[], &mut msg1).unwrap();

    // Our responder reads msg1; the `s` token reveals the initiator static.
    let r_hs = IX::responder(EphemeralOnly::new(rand::make_rng::<StdRng>()), &[])
        .read_message_1(exact(&msg1[..msg1_len]))
        .unwrap();

    // The revealed initiator static must match snow's.
    assert_eq!(
        r_hs.remote_static().to_bytes(),
        snow_initiator_keypair.public.as_slice(),
    );

    // msg2: <- e, ee, se, s, es (our responder sends)
    let (msg2, mut r_transport) = r_hs.write_message_2(responder_static).unwrap();

    let mut buf = [0u8; 256];
    snow_initiator.read_message(&msg2, &mut buf).unwrap();

    // The static snow received must match ours.
    assert_eq!(
        snow_initiator.get_remote_static().unwrap(),
        responder_pub.to_bytes(),
    );

    assert_eq!(
        r_transport.session_id().as_ref(),
        snow_initiator.get_handshake_hash(),
    );

    let mut snow_initiator = snow_initiator.into_transport_mode().unwrap();

    // Transport: bidirectional exchange.
    let plaintext = b"hello from snow IX initiator";
    let mut ct = [0u8; 256];
    let ct_len = snow_initiator.write_message(plaintext, &mut ct).unwrap();
    let mut pt = [0u8; 256];
    let pt_len = r_transport.receive(&ct[..ct_len], &mut pt).unwrap();
    assert_eq!(&pt[..pt_len], plaintext);

    let reply = b"hello from hiss IX responder";
    let mut ct = [0u8; 256];
    let ct_len = r_transport.send(reply, &mut ct).unwrap();
    let mut pt = [0u8; 256];
    let pt_len = snow_initiator.read_message(&ct[..ct_len], &mut pt).unwrap();
    assert_eq!(&pt[..pt_len], reply);
}

// ── XK: our initiator ↔ snow responder ──────────────────────────

#[test]
fn xk_hiss_initiator_snow_responder() {
    let mut provider = EphemeralOnly::new(rand::make_rng::<StdRng>());
    let initiator_static = provider.generate::<P256>().unwrap();
    let initiator_pub = provider.public(&initiator_static).unwrap();

    let proto = "Noise_XK_P256_ChaChaPoly_BLAKE2b";

    // ── Snow responder setup (responder static is pre-known to peer) ──
    let snow_responder_builder = snow::Builder::new(proto.parse().unwrap());
    let snow_responder_keypair = snow_responder_builder.generate_keypair().unwrap();
    let responder_pub = P256::public_key_from_bytes(&snow_responder_keypair.public).unwrap();

    let mut snow_responder = snow_responder_builder
        .local_private_key(&snow_responder_keypair.private)
        .unwrap()
        .build_responder()
        .unwrap();

    // ── Our initiator setup: pre-message `<- s` is a ctor arg ──
    hiss::noise! {
        pub XK<P256, ChaChaPoly, Blake2b> { <- s ... -> e, es <- e, ee -> s, se }
    }

    // msg1: -> e, es (our initiator sends)
    let (msg1, i_hs) = XK::initiator(
        EphemeralOnly::new(rand::make_rng::<StdRng>()),
        &[],
        responder_pub,
    )
    .write_message_1()
    .unwrap();

    let mut buf = [0u8; 256];
    snow_responder.read_message(&msg1, &mut buf).unwrap();

    // msg2: <- e, ee (snow responder sends)
    let mut msg2 = [0u8; 256];
    let msg2_len = snow_responder.write_message(&[], &mut msg2).unwrap();
    let i_hs = i_hs.read_message_2(exact(&msg2[..msg2_len])).unwrap();

    // msg3: -> s, se (our initiator sends; its static is encrypted)
    let (msg3, mut i_transport) = i_hs.write_message_3(initiator_static).unwrap();

    let mut buf = [0u8; 256];
    snow_responder.read_message(&msg3, &mut buf).unwrap();

    // The static snow received (encrypted in msg3) must match ours.
    assert_eq!(
        snow_responder.get_remote_static().unwrap(),
        initiator_pub.to_bytes(),
    );

    assert_eq!(
        i_transport.session_id().as_ref(),
        snow_responder.get_handshake_hash(),
    );

    let mut snow_responder = snow_responder.into_transport_mode().unwrap();

    // Transport: bidirectional exchange.
    let plaintext = b"hello from hiss XK initiator";
    let mut ct = [0u8; 256];
    let ct_len = i_transport.send(plaintext, &mut ct).unwrap();
    let mut pt = [0u8; 256];
    let pt_len = snow_responder.read_message(&ct[..ct_len], &mut pt).unwrap();
    assert_eq!(&pt[..pt_len], plaintext);

    let reply = b"hello from snow XK responder";
    let mut ct = [0u8; 256];
    let ct_len = snow_responder.write_message(reply, &mut ct).unwrap();
    let mut pt = [0u8; 256];
    let pt_len = i_transport.receive(&ct[..ct_len], &mut pt).unwrap();
    assert_eq!(&pt[..pt_len], reply);
}

// ── XK: snow initiator ↔ our responder ──────────────────────────

#[test]
fn xk_snow_initiator_hiss_responder() {
    let mut provider = EphemeralOnly::new(rand::make_rng::<StdRng>());
    let responder_static = provider.generate::<P256>().unwrap();
    let responder_pub = provider.public(&responder_static).unwrap();

    let proto = "Noise_XK_P256_ChaChaPoly_BLAKE2b";

    // ── Snow initiator setup (pre-knows the responder static) ──
    let snow_initiator_builder = snow::Builder::new(proto.parse().unwrap());
    let snow_initiator_keypair = snow_initiator_builder.generate_keypair().unwrap();

    let mut snow_initiator = snow_initiator_builder
        .local_private_key(&snow_initiator_keypair.private)
        .unwrap()
        .remote_public_key(responder_pub.to_bytes())
        .unwrap()
        .build_initiator()
        .unwrap();

    // ── Our responder setup: pre-message `<- s` is a ctor arg ──
    hiss::noise! {
        pub XK<P256, ChaChaPoly, Blake2b> { <- s ... -> e, es <- e, ee -> s, se }
    }

    // msg1: -> e, es (snow initiator sends)
    let mut msg1 = [0u8; 256];
    let msg1_len = snow_initiator.write_message(&[], &mut msg1).unwrap();

    // Our responder reads msg1 (-> e, es).
    let r_hs = XK::responder(
        EphemeralOnly::new(rand::make_rng::<StdRng>()),
        &[],
        responder_static,
    )
    .unwrap()
    .read_message_1(exact(&msg1[..msg1_len]))
    .unwrap();

    // msg2: <- e, ee (our responder sends)
    let (msg2, r_hs) = r_hs.write_message_2().unwrap();

    let mut buf = [0u8; 256];
    snow_initiator.read_message(&msg2, &mut buf).unwrap();

    // msg3: -> s, se (snow initiator sends; its static is encrypted)
    let mut msg3 = [0u8; 256];
    let msg3_len = snow_initiator.write_message(&[], &mut msg3).unwrap();

    // Our responder reads msg3; the `s` token reveals the initiator static.
    let mut r_transport = r_hs.read_message_3(exact(&msg3[..msg3_len])).unwrap();

    // The revealed initiator static must match snow's.
    assert_eq!(
        r_transport.remote_static().unwrap().to_bytes(),
        snow_initiator_keypair.public.as_slice(),
    );

    assert_eq!(
        r_transport.session_id().as_ref(),
        snow_initiator.get_handshake_hash(),
    );

    let mut snow_initiator = snow_initiator.into_transport_mode().unwrap();

    // Transport: bidirectional exchange.
    let plaintext = b"hello from snow XK initiator";
    let mut ct = [0u8; 256];
    let ct_len = snow_initiator.write_message(plaintext, &mut ct).unwrap();
    let mut pt = [0u8; 256];
    let pt_len = r_transport.receive(&ct[..ct_len], &mut pt).unwrap();
    assert_eq!(&pt[..pt_len], plaintext);

    let reply = b"hello from hiss XK responder";
    let mut ct = [0u8; 256];
    let ct_len = r_transport.send(reply, &mut ct).unwrap();
    let mut pt = [0u8; 256];
    let pt_len = snow_initiator.read_message(&ct[..ct_len], &mut pt).unwrap();
    assert_eq!(&pt[..pt_len], reply);
}

// ── NN: our initiator ↔ snow responder ──────────────────────────

#[test]
fn nn_hiss_initiator_snow_responder() {
    let proto = "Noise_NN_P256_ChaChaPoly_BLAKE2b";

    // ── Snow responder setup (anonymous: no static) ──────────
    let mut snow_responder = snow::Builder::new(proto.parse().unwrap())
        .build_responder()
        .unwrap();

    // ── Our initiator setup (anonymous: no static, no pre-known peer) ──
    hiss::noise! { pub NN<P256, ChaChaPoly, Blake2b> { -> e <- e, ee } }

    // msg1: -> e (bare ephemeral; 65 bytes, cipher never keyed)
    let (msg1, i_hs) = NN::initiator(EphemeralOnly::new(rand::make_rng::<StdRng>()), &[])
        .write_message_1()
        .unwrap();
    assert_eq!(NN::MSG1_SIZE, 65);

    let mut buf = [0u8; 256];
    snow_responder.read_message(&msg1, &mut buf).unwrap();

    // msg2: <- e, ee (snow responder sends)
    let mut msg2 = [0u8; 256];
    let msg2_len = snow_responder.write_message(&[], &mut msg2).unwrap();
    let mut i_transport = i_hs.read_message_2(exact(&msg2[..msg2_len])).unwrap();

    assert_eq!(
        i_transport.session_id().as_ref(),
        snow_responder.get_handshake_hash(),
    );

    let mut snow_responder = snow_responder.into_transport_mode().unwrap();

    // Transport: bidirectional exchange.
    let plaintext = b"hello from hiss NN initiator";
    let mut ct = [0u8; 256];
    let ct_len = i_transport.send(plaintext, &mut ct).unwrap();
    let mut pt = [0u8; 256];
    let pt_len = snow_responder.read_message(&ct[..ct_len], &mut pt).unwrap();
    assert_eq!(&pt[..pt_len], plaintext);

    let reply = b"hello from snow NN responder";
    let mut ct = [0u8; 256];
    let ct_len = snow_responder.write_message(reply, &mut ct).unwrap();
    let mut pt = [0u8; 256];
    let pt_len = i_transport.receive(&ct[..ct_len], &mut pt).unwrap();
    assert_eq!(&pt[..pt_len], reply);
}

// ── NN: snow initiator ↔ our responder ──────────────────────────

#[test]
fn nn_snow_initiator_hiss_responder() {
    let proto = "Noise_NN_P256_ChaChaPoly_BLAKE2b";

    // ── Snow initiator setup (anonymous: no static) ──────────
    let mut snow_initiator = snow::Builder::new(proto.parse().unwrap())
        .build_initiator()
        .unwrap();

    // ── Our responder setup (anonymous: no static) ───────────
    hiss::noise! { pub NN<P256, ChaChaPoly, Blake2b> { -> e <- e, ee } }

    // msg1: -> e (snow initiator sends)
    let mut msg1 = [0u8; 256];
    let msg1_len = snow_initiator.write_message(&[], &mut msg1).unwrap();

    // Our responder reads msg1.
    let r_hs = NN::responder(EphemeralOnly::new(rand::make_rng::<StdRng>()), &[])
        .read_message_1(exact(&msg1[..msg1_len]))
        .unwrap();

    // msg2: <- e, ee (our responder sends)
    let (msg2, mut r_transport) = r_hs.write_message_2().unwrap();

    let mut buf = [0u8; 256];
    snow_initiator.read_message(&msg2, &mut buf).unwrap();

    assert_eq!(
        r_transport.session_id().as_ref(),
        snow_initiator.get_handshake_hash(),
    );

    let mut snow_initiator = snow_initiator.into_transport_mode().unwrap();

    // Transport: bidirectional exchange.
    let plaintext = b"hello from snow NN initiator";
    let mut ct = [0u8; 256];
    let ct_len = snow_initiator.write_message(plaintext, &mut ct).unwrap();
    let mut pt = [0u8; 256];
    let pt_len = r_transport.receive(&ct[..ct_len], &mut pt).unwrap();
    assert_eq!(&pt[..pt_len], plaintext);

    let reply = b"hello from hiss NN responder";
    let mut ct = [0u8; 256];
    let ct_len = r_transport.send(reply, &mut ct).unwrap();
    let mut pt = [0u8; 256];
    let pt_len = snow_initiator.read_message(&ct[..ct_len], &mut pt).unwrap();
    assert_eq!(&pt[..pt_len], reply);
}

// ── XX: our initiator ↔ snow responder ──────────────────────────

#[test]
fn xx_hiss_initiator_snow_responder() {
    let mut provider = EphemeralOnly::new(rand::make_rng::<StdRng>());
    let initiator_static = provider.generate::<P256>().unwrap();
    let initiator_pub = provider.public(&initiator_static).unwrap();

    let proto = "Noise_XX_P256_ChaChaPoly_BLAKE2b";

    // ── Snow responder setup: own static, no pre-known peer static ──
    let snow_responder_builder = snow::Builder::new(proto.parse().unwrap());
    let snow_responder_keypair = snow_responder_builder.generate_keypair().unwrap();
    let responder_static_pub = P256::public_key_from_bytes(&snow_responder_keypair.public).unwrap();

    let mut snow_responder = snow_responder_builder
        .local_private_key(&snow_responder_keypair.private)
        .unwrap()
        .build_responder()
        .unwrap();

    // ── Our initiator setup (no pre-messages: neither static pre-known) ──
    hiss::noise! { pub XX<P256, ChaChaPoly, Blake2b> { -> e <- e, ee, s, es -> s, se } }

    // msg1: -> e (bare ephemeral; 65 bytes, cipher never keyed)
    let (msg1, i_hs) = XX::initiator(EphemeralOnly::new(rand::make_rng::<StdRng>()), &[])
        .write_message_1()
        .unwrap();
    assert_eq!(XX::MSG1_SIZE, 65);

    let mut buf = [0u8; 256];
    snow_responder.read_message(&msg1, &mut buf).unwrap();

    // msg2: <- e, ee, s, es (snow responder sends; its static is encrypted)
    let mut msg2 = [0u8; 256];
    let msg2_len = snow_responder.write_message(&[], &mut msg2).unwrap();
    let i_hs = i_hs.read_message_2(exact(&msg2[..msg2_len])).unwrap();
    // The static snow revealed (encrypted in msg2) must match snow's.
    assert_eq!(
        i_hs.remote_static().to_bytes(),
        responder_static_pub.to_bytes(),
    );

    // msg3: -> s, se (our initiator sends; its static is encrypted)
    let (msg3, mut i_transport) = i_hs.write_message_3(initiator_static).unwrap();

    let mut buf = [0u8; 256];
    snow_responder.read_message(&msg3, &mut buf).unwrap();

    // The static snow received (encrypted in msg3) must match ours.
    assert_eq!(
        snow_responder.get_remote_static().unwrap(),
        initiator_pub.to_bytes(),
    );

    assert_eq!(
        i_transport.session_id().as_ref(),
        snow_responder.get_handshake_hash(),
    );

    let mut snow_responder = snow_responder.into_transport_mode().unwrap();

    // Transport: bidirectional exchange.
    let plaintext = b"hello from hiss XX initiator";
    let mut ct = [0u8; 256];
    let ct_len = i_transport.send(plaintext, &mut ct).unwrap();
    let mut pt = [0u8; 256];
    let pt_len = snow_responder.read_message(&ct[..ct_len], &mut pt).unwrap();
    assert_eq!(&pt[..pt_len], plaintext);

    let reply = b"hello from snow XX responder";
    let mut ct = [0u8; 256];
    let ct_len = snow_responder.write_message(reply, &mut ct).unwrap();
    let mut pt = [0u8; 256];
    let pt_len = i_transport.receive(&ct[..ct_len], &mut pt).unwrap();
    assert_eq!(&pt[..pt_len], reply);
}

// ── XX: snow initiator ↔ our responder ──────────────────────────

#[test]
fn xx_snow_initiator_hiss_responder() {
    let mut provider = EphemeralOnly::new(rand::make_rng::<StdRng>());
    let responder_static = provider.generate::<P256>().unwrap();
    let responder_pub = provider.public(&responder_static).unwrap();

    let proto = "Noise_XX_P256_ChaChaPoly_BLAKE2b";

    // ── Snow initiator setup: own static, no pre-known peer static ──
    let snow_initiator_builder = snow::Builder::new(proto.parse().unwrap());
    let snow_initiator_keypair = snow_initiator_builder.generate_keypair().unwrap();

    let mut snow_initiator = snow_initiator_builder
        .local_private_key(&snow_initiator_keypair.private)
        .unwrap()
        .build_initiator()
        .unwrap();

    // ── Our responder setup (no pre-messages: neither static pre-known) ──
    hiss::noise! { pub XX<P256, ChaChaPoly, Blake2b> { -> e <- e, ee, s, es -> s, se } }

    // msg1: -> e (snow initiator sends)
    let mut msg1 = [0u8; 256];
    let msg1_len = snow_initiator.write_message(&[], &mut msg1).unwrap();

    // Our responder reads msg1.
    let r_hs = XX::responder(EphemeralOnly::new(rand::make_rng::<StdRng>()), &[])
        .read_message_1(exact(&msg1[..msg1_len]))
        .unwrap();

    // msg2: <- e, ee, s, es (our responder sends; its static is encrypted)
    let (msg2, r_hs) = r_hs.write_message_2(responder_static).unwrap();

    let mut buf = [0u8; 256];
    snow_initiator.read_message(&msg2, &mut buf).unwrap();

    // The static snow received in msg2 (encrypted) must match ours.
    assert_eq!(
        snow_initiator.get_remote_static().unwrap(),
        responder_pub.to_bytes(),
    );

    // msg3: -> s, se (snow initiator sends; its static is encrypted)
    let mut msg3 = [0u8; 256];
    let msg3_len = snow_initiator.write_message(&[], &mut msg3).unwrap();

    // Our responder reads msg3; the `s` token reveals the initiator static.
    let mut r_transport = r_hs.read_message_3(exact(&msg3[..msg3_len])).unwrap();

    // The revealed initiator static must match snow's.
    assert_eq!(
        r_transport.remote_static().unwrap().to_bytes(),
        snow_initiator_keypair.public.as_slice(),
    );

    assert_eq!(
        r_transport.session_id().as_ref(),
        snow_initiator.get_handshake_hash(),
    );

    let mut snow_initiator = snow_initiator.into_transport_mode().unwrap();

    // Transport: bidirectional exchange.
    let plaintext = b"hello from snow XX initiator";
    let mut ct = [0u8; 256];
    let ct_len = snow_initiator.write_message(plaintext, &mut ct).unwrap();
    let mut pt = [0u8; 256];
    let pt_len = r_transport.receive(&ct[..ct_len], &mut pt).unwrap();
    assert_eq!(&pt[..pt_len], plaintext);

    let reply = b"hello from hiss XX responder";
    let mut ct = [0u8; 256];
    let ct_len = r_transport.send(reply, &mut ct).unwrap();
    let mut pt = [0u8; 256];
    let pt_len = snow_initiator.read_message(&ct[..ct_len], &mut pt).unwrap();
    assert_eq!(&pt[..pt_len], reply);
}

// ── X: our initiator ↔ snow responder (one-way seal) ────────────

#[test]
fn x_hiss_initiator_snow_responder() {
    let mut provider = EphemeralOnly::new(rand::make_rng::<StdRng>());

    // The initiator's own static is transmitted (encrypted) in msg1.
    let alice_static = provider.generate::<P256>().unwrap();

    let payload: [u8; 32] = [0x42; 32];

    let proto = "Noise_X_P256_ChaChaPoly_BLAKE2b";

    // Snow generates Bob's keys.
    let snow_builder = snow::Builder::new(proto.parse().unwrap());
    let bob_keypair = snow_builder.generate_keypair().unwrap();
    let bob_pub = P256::public_key_from_bytes(&bob_keypair.public).unwrap();

    // X's only pre-message is `<- s`: the snow responder does NOT pre-know
    // the initiator's static (it arrives encrypted in msg1 via the `s`
    // token), so there is no `remote_public_key` on the responder builder.
    let mut snow_responder = snow::Builder::new(proto.parse().unwrap())
        .local_private_key(&bob_keypair.private)
        .unwrap()
        .build_responder()
        .unwrap();

    // ── Our initiator seals ──────────────────────────────────
    hiss::noise! { pub X<P256, ChaChaPoly, Blake2b> { <- s ... -> e, es, s, ss } }

    // msg1: -> e, es, s, ss
    let (msg, mut transport) =
        X::initiator(EphemeralOnly::new(rand::make_rng::<StdRng>()), &[], bob_pub)
            .write_message_1(alice_static)
            .unwrap();
    // e (65) + encrypted s (81) + payload tag (16)
    assert_eq!(X::MSG1_SIZE, 162);

    let mut sealed = [0u8; 64];
    let sealed_len = transport.encrypt(&payload, &mut sealed).unwrap();

    // ── Snow responder opens ─────────────────────────────────
    let mut buf = [0u8; 256];
    let _len = snow_responder.read_message(&msg, &mut buf).unwrap();

    let mut snow_responder = snow_responder.into_transport_mode().unwrap();

    let mut opened = [0u8; 256];
    let opened_len = snow_responder
        .read_message(&sealed[..sealed_len], &mut opened)
        .unwrap();

    assert_eq!(opened_len, 32);
    assert_eq!(&opened[..opened_len], &payload);
}

// ── XX over SHA-256: our initiator ↔ snow responder ─────────────
//
// The rest of this file is BLAKE2b; these two are the live counterpart to
// the frozen `Noise_XX_P256_ChaChaPoly_SHA256` vectors in
// `tests/noise_kat.rs`, and the only place a 32-byte handshake hash is
// checked against an independent implementation.

#[test]
fn xx_sha256_hiss_initiator_snow_responder() {
    let mut provider = EphemeralOnly::new(rand::make_rng::<StdRng>());
    let initiator_static = provider.generate::<P256>().unwrap();
    let initiator_pub = provider.public(&initiator_static).unwrap();

    let proto = "Noise_XX_P256_ChaChaPoly_SHA256";

    // ── Snow responder setup: own static, no pre-known peer static ──
    let snow_responder_builder = snow::Builder::new(proto.parse().unwrap());
    let snow_responder_keypair = snow_responder_builder.generate_keypair().unwrap();
    let responder_static_pub = P256::public_key_from_bytes(&snow_responder_keypair.public).unwrap();

    let mut snow_responder = snow_responder_builder
        .local_private_key(&snow_responder_keypair.private)
        .unwrap()
        .build_responder()
        .unwrap();

    // ── Our initiator setup (no pre-messages: neither static pre-known) ──
    hiss::noise! { pub XX<P256, ChaChaPoly, Sha256> { -> e <- e, ee, s, es -> s, se } }

    // msg1: -> e (bare ephemeral; the wire size is hash-independent)
    let (msg1, i_hs) = XX::initiator(EphemeralOnly::new(rand::make_rng::<StdRng>()), &[])
        .write_message_1()
        .unwrap();
    assert_eq!(XX::MSG1_SIZE, 65);

    let mut buf = [0u8; 256];
    snow_responder.read_message(&msg1, &mut buf).unwrap();

    // msg2: <- e, ee, s, es (snow responder sends; its static is encrypted)
    let mut msg2 = [0u8; 256];
    let msg2_len = snow_responder.write_message(&[], &mut msg2).unwrap();
    let i_hs = i_hs.read_message_2(exact(&msg2[..msg2_len])).unwrap();
    assert_eq!(
        i_hs.remote_static().to_bytes(),
        responder_static_pub.to_bytes(),
    );

    // msg3: -> s, se (our initiator sends; its static is encrypted)
    let (msg3, mut i_transport) = i_hs.write_message_3(initiator_static).unwrap();

    let mut buf = [0u8; 256];
    snow_responder.read_message(&msg3, &mut buf).unwrap();

    assert_eq!(
        snow_responder.get_remote_static().unwrap(),
        initiator_pub.to_bytes(),
    );

    // 32 bytes, where the BLAKE2b pair above agrees on 64.
    assert_eq!(i_transport.session_id().as_ref().len(), 32);
    assert_eq!(
        i_transport.session_id().as_ref(),
        snow_responder.get_handshake_hash(),
    );

    let mut snow_responder = snow_responder.into_transport_mode().unwrap();

    // Transport: bidirectional exchange.
    let plaintext = b"hello from hiss XX/SHA256 initiator";
    let mut ct = [0u8; 256];
    let ct_len = i_transport.send(plaintext, &mut ct).unwrap();
    let mut pt = [0u8; 256];
    let pt_len = snow_responder.read_message(&ct[..ct_len], &mut pt).unwrap();
    assert_eq!(&pt[..pt_len], plaintext);

    let reply = b"hello from snow XX/SHA256 responder";
    let mut ct = [0u8; 256];
    let ct_len = snow_responder.write_message(reply, &mut ct).unwrap();
    let mut pt = [0u8; 256];
    let pt_len = i_transport.receive(&ct[..ct_len], &mut pt).unwrap();
    assert_eq!(&pt[..pt_len], reply);
}

// ── XX over SHA-256: snow initiator ↔ our responder ─────────────

#[test]
fn xx_sha256_snow_initiator_hiss_responder() {
    let mut provider = EphemeralOnly::new(rand::make_rng::<StdRng>());
    let responder_static = provider.generate::<P256>().unwrap();
    let responder_pub = provider.public(&responder_static).unwrap();

    let proto = "Noise_XX_P256_ChaChaPoly_SHA256";

    // ── Snow initiator setup: own static, no pre-known peer static ──
    let snow_initiator_builder = snow::Builder::new(proto.parse().unwrap());
    let snow_initiator_keypair = snow_initiator_builder.generate_keypair().unwrap();

    let mut snow_initiator = snow_initiator_builder
        .local_private_key(&snow_initiator_keypair.private)
        .unwrap()
        .build_initiator()
        .unwrap();

    // ── Our responder setup (no pre-messages: neither static pre-known) ──
    hiss::noise! { pub XX<P256, ChaChaPoly, Sha256> { -> e <- e, ee, s, es -> s, se } }

    // msg1: -> e (snow initiator sends)
    let mut msg1 = [0u8; 256];
    let msg1_len = snow_initiator.write_message(&[], &mut msg1).unwrap();

    // Our responder reads msg1.
    let r_hs = XX::responder(EphemeralOnly::new(rand::make_rng::<StdRng>()), &[])
        .read_message_1(exact(&msg1[..msg1_len]))
        .unwrap();

    // msg2: <- e, ee, s, es (our responder sends; its static is encrypted)
    let (msg2, r_hs) = r_hs.write_message_2(responder_static).unwrap();

    let mut buf = [0u8; 256];
    snow_initiator.read_message(&msg2, &mut buf).unwrap();

    assert_eq!(
        snow_initiator.get_remote_static().unwrap(),
        responder_pub.to_bytes(),
    );

    // msg3: -> s, se (snow initiator sends; its static is encrypted)
    let mut msg3 = [0u8; 256];
    let msg3_len = snow_initiator.write_message(&[], &mut msg3).unwrap();

    // Our responder reads msg3; the `s` token reveals the initiator static.
    let mut r_transport = r_hs.read_message_3(exact(&msg3[..msg3_len])).unwrap();

    assert_eq!(
        r_transport.remote_static().unwrap().to_bytes(),
        snow_initiator_keypair.public.as_slice(),
    );

    assert_eq!(r_transport.session_id().as_ref().len(), 32);
    assert_eq!(
        r_transport.session_id().as_ref(),
        snow_initiator.get_handshake_hash(),
    );

    let mut snow_initiator = snow_initiator.into_transport_mode().unwrap();

    // Transport: bidirectional exchange.
    let plaintext = b"hello from snow XX/SHA256 initiator";
    let mut ct = [0u8; 256];
    let ct_len = snow_initiator.write_message(plaintext, &mut ct).unwrap();
    let mut pt = [0u8; 256];
    let pt_len = r_transport.receive(&ct[..ct_len], &mut pt).unwrap();
    assert_eq!(&pt[..pt_len], plaintext);

    let reply = b"hello from hiss XX/SHA256 responder";
    let mut ct = [0u8; 256];
    let ct_len = r_transport.send(reply, &mut ct).unwrap();
    let mut pt = [0u8; 256];
    let pt_len = snow_initiator.read_message(&ct[..ct_len], &mut pt).unwrap();
    assert_eq!(&pt[..pt_len], reply);
}

// ── XX over BLAKE2s: our initiator ↔ snow responder ─────────────
//
// BLAKE2s has no frozen P-256 corpus — `tests/noise_cacophony.rs` covers
// it over 25519 and 448 — so these two are the only place hiss's BLAKE2s
// is checked against an independent implementation on P-256, and the only
// live (non-frozen) check of it anywhere.

#[test]
fn xx_blake2s_hiss_initiator_snow_responder() {
    let mut provider = EphemeralOnly::new(rand::make_rng::<StdRng>());
    let initiator_static = provider.generate::<P256>().unwrap();
    let initiator_pub = provider.public(&initiator_static).unwrap();

    let proto = "Noise_XX_P256_ChaChaPoly_BLAKE2s";

    // ── Snow responder setup: own static, no pre-known peer static ──
    let snow_responder_builder = snow::Builder::new(proto.parse().unwrap());
    let snow_responder_keypair = snow_responder_builder.generate_keypair().unwrap();
    let responder_static_pub = P256::public_key_from_bytes(&snow_responder_keypair.public).unwrap();

    let mut snow_responder = snow_responder_builder
        .local_private_key(&snow_responder_keypair.private)
        .unwrap()
        .build_responder()
        .unwrap();

    // ── Our initiator setup (no pre-messages: neither static pre-known) ──
    hiss::noise! { pub XX<P256, ChaChaPoly, Blake2s> { -> e <- e, ee, s, es -> s, se } }

    // msg1: -> e (bare ephemeral; the wire size is hash-independent)
    let (msg1, i_hs) = XX::initiator(EphemeralOnly::new(rand::make_rng::<StdRng>()), &[])
        .write_message_1()
        .unwrap();
    assert_eq!(XX::MSG1_SIZE, 65);

    let mut buf = [0u8; 256];
    snow_responder.read_message(&msg1, &mut buf).unwrap();

    // msg2: <- e, ee, s, es (snow responder sends; its static is encrypted)
    let mut msg2 = [0u8; 256];
    let msg2_len = snow_responder.write_message(&[], &mut msg2).unwrap();
    let i_hs = i_hs.read_message_2(exact(&msg2[..msg2_len])).unwrap();
    assert_eq!(
        i_hs.remote_static().to_bytes(),
        responder_static_pub.to_bytes(),
    );

    // msg3: -> s, se (our initiator sends; its static is encrypted)
    let (msg3, mut i_transport) = i_hs.write_message_3(initiator_static).unwrap();

    let mut buf = [0u8; 256];
    snow_responder.read_message(&msg3, &mut buf).unwrap();

    assert_eq!(
        snow_responder.get_remote_static().unwrap(),
        initiator_pub.to_bytes(),
    );

    assert_eq!(i_transport.session_id().as_ref().len(), 32);
    assert_eq!(
        i_transport.session_id().as_ref(),
        snow_responder.get_handshake_hash(),
    );

    let mut snow_responder = snow_responder.into_transport_mode().unwrap();

    // Transport: bidirectional exchange.
    let plaintext = b"hello from hiss XX/BLAKE2s initiator";
    let mut ct = [0u8; 256];
    let ct_len = i_transport.send(plaintext, &mut ct).unwrap();
    let mut pt = [0u8; 256];
    let pt_len = snow_responder.read_message(&ct[..ct_len], &mut pt).unwrap();
    assert_eq!(&pt[..pt_len], plaintext);

    let reply = b"hello from snow XX/BLAKE2s responder";
    let mut ct = [0u8; 256];
    let ct_len = snow_responder.write_message(reply, &mut ct).unwrap();
    let mut pt = [0u8; 256];
    let pt_len = i_transport.receive(&ct[..ct_len], &mut pt).unwrap();
    assert_eq!(&pt[..pt_len], reply);
}

// ── XX over BLAKE2s: snow initiator ↔ our responder ─────────────

#[test]
fn xx_blake2s_snow_initiator_hiss_responder() {
    let mut provider = EphemeralOnly::new(rand::make_rng::<StdRng>());
    let responder_static = provider.generate::<P256>().unwrap();
    let responder_pub = provider.public(&responder_static).unwrap();

    let proto = "Noise_XX_P256_ChaChaPoly_BLAKE2s";

    // ── Snow initiator setup: own static, no pre-known peer static ──
    let snow_initiator_builder = snow::Builder::new(proto.parse().unwrap());
    let snow_initiator_keypair = snow_initiator_builder.generate_keypair().unwrap();

    let mut snow_initiator = snow_initiator_builder
        .local_private_key(&snow_initiator_keypair.private)
        .unwrap()
        .build_initiator()
        .unwrap();

    // ── Our responder setup (no pre-messages: neither static pre-known) ──
    hiss::noise! { pub XX<P256, ChaChaPoly, Blake2s> { -> e <- e, ee, s, es -> s, se } }

    // msg1: -> e (snow initiator sends)
    let mut msg1 = [0u8; 256];
    let msg1_len = snow_initiator.write_message(&[], &mut msg1).unwrap();

    // Our responder reads msg1.
    let r_hs = XX::responder(EphemeralOnly::new(rand::make_rng::<StdRng>()), &[])
        .read_message_1(exact(&msg1[..msg1_len]))
        .unwrap();

    // msg2: <- e, ee, s, es (our responder sends; its static is encrypted)
    let (msg2, r_hs) = r_hs.write_message_2(responder_static).unwrap();

    let mut buf = [0u8; 256];
    snow_initiator.read_message(&msg2, &mut buf).unwrap();

    assert_eq!(
        snow_initiator.get_remote_static().unwrap(),
        responder_pub.to_bytes(),
    );

    // msg3: -> s, se (snow initiator sends; its static is encrypted)
    let mut msg3 = [0u8; 256];
    let msg3_len = snow_initiator.write_message(&[], &mut msg3).unwrap();

    // Our responder reads msg3; the `s` token reveals the initiator static.
    let mut r_transport = r_hs.read_message_3(exact(&msg3[..msg3_len])).unwrap();

    assert_eq!(
        r_transport.remote_static().unwrap().to_bytes(),
        snow_initiator_keypair.public.as_slice(),
    );

    assert_eq!(r_transport.session_id().as_ref().len(), 32);
    assert_eq!(
        r_transport.session_id().as_ref(),
        snow_initiator.get_handshake_hash(),
    );

    let mut snow_initiator = snow_initiator.into_transport_mode().unwrap();

    // Transport: bidirectional exchange.
    let plaintext = b"hello from snow XX/BLAKE2s initiator";
    let mut ct = [0u8; 256];
    let ct_len = snow_initiator.write_message(plaintext, &mut ct).unwrap();
    let mut pt = [0u8; 256];
    let pt_len = r_transport.receive(&ct[..ct_len], &mut pt).unwrap();
    assert_eq!(&pt[..pt_len], plaintext);

    let reply = b"hello from hiss XX/BLAKE2s responder";
    let mut ct = [0u8; 256];
    let ct_len = r_transport.send(reply, &mut ct).unwrap();
    let mut pt = [0u8; 256];
    let pt_len = snow_initiator.read_message(&ct[..ct_len], &mut pt).unwrap();
    assert_eq!(&pt[..pt_len], reply);
}

// ── XX over SHA-512: our initiator ↔ snow responder ─────────────
//
// SHA-512 has no frozen P-256 corpus — `tests/noise_cacophony.rs` covers
// it over 25519 and 448 — so these two are the only place hiss's SHA-512
// is checked against an independent implementation on P-256.

#[test]
fn xx_sha512_hiss_initiator_snow_responder() {
    let mut provider = EphemeralOnly::new(rand::make_rng::<StdRng>());
    let initiator_static = provider.generate::<P256>().unwrap();
    let initiator_pub = provider.public(&initiator_static).unwrap();

    let proto = "Noise_XX_P256_ChaChaPoly_SHA512";

    // ── Snow responder setup: own static, no pre-known peer static ──
    let snow_responder_builder = snow::Builder::new(proto.parse().unwrap());
    let snow_responder_keypair = snow_responder_builder.generate_keypair().unwrap();
    let responder_static_pub = P256::public_key_from_bytes(&snow_responder_keypair.public).unwrap();

    let mut snow_responder = snow_responder_builder
        .local_private_key(&snow_responder_keypair.private)
        .unwrap()
        .build_responder()
        .unwrap();

    // ── Our initiator setup (no pre-messages: neither static pre-known) ──
    hiss::noise! { pub XX<P256, ChaChaPoly, Sha512> { -> e <- e, ee, s, es -> s, se } }

    // msg1: -> e (bare ephemeral; the wire size is hash-independent)
    let (msg1, i_hs) = XX::initiator(EphemeralOnly::new(rand::make_rng::<StdRng>()), &[])
        .write_message_1()
        .unwrap();
    assert_eq!(XX::MSG1_SIZE, 65);

    let mut buf = [0u8; 256];
    snow_responder.read_message(&msg1, &mut buf).unwrap();

    // msg2: <- e, ee, s, es (snow responder sends; its static is encrypted)
    let mut msg2 = [0u8; 256];
    let msg2_len = snow_responder.write_message(&[], &mut msg2).unwrap();
    let i_hs = i_hs.read_message_2(exact(&msg2[..msg2_len])).unwrap();
    assert_eq!(
        i_hs.remote_static().to_bytes(),
        responder_static_pub.to_bytes(),
    );

    // msg3: -> s, se (our initiator sends; its static is encrypted)
    let (msg3, mut i_transport) = i_hs.write_message_3(initiator_static).unwrap();

    let mut buf = [0u8; 256];
    snow_responder.read_message(&msg3, &mut buf).unwrap();

    assert_eq!(
        snow_responder.get_remote_static().unwrap(),
        initiator_pub.to_bytes(),
    );

    // 64 bytes, like the BLAKE2b pairs above.
    assert_eq!(i_transport.session_id().as_ref().len(), 64);
    assert_eq!(
        i_transport.session_id().as_ref(),
        snow_responder.get_handshake_hash(),
    );

    let mut snow_responder = snow_responder.into_transport_mode().unwrap();

    // Transport: bidirectional exchange.
    let plaintext = b"hello from hiss XX/SHA512 initiator";
    let mut ct = [0u8; 256];
    let ct_len = i_transport.send(plaintext, &mut ct).unwrap();
    let mut pt = [0u8; 256];
    let pt_len = snow_responder.read_message(&ct[..ct_len], &mut pt).unwrap();
    assert_eq!(&pt[..pt_len], plaintext);

    let reply = b"hello from snow XX/SHA512 responder";
    let mut ct = [0u8; 256];
    let ct_len = snow_responder.write_message(reply, &mut ct).unwrap();
    let mut pt = [0u8; 256];
    let pt_len = i_transport.receive(&ct[..ct_len], &mut pt).unwrap();
    assert_eq!(&pt[..pt_len], reply);
}

// ── XX over SHA-512: snow initiator ↔ our responder ─────────────

#[test]
fn xx_sha512_snow_initiator_hiss_responder() {
    let mut provider = EphemeralOnly::new(rand::make_rng::<StdRng>());
    let responder_static = provider.generate::<P256>().unwrap();
    let responder_pub = provider.public(&responder_static).unwrap();

    let proto = "Noise_XX_P256_ChaChaPoly_SHA512";

    // ── Snow initiator setup: own static, no pre-known peer static ──
    let snow_initiator_builder = snow::Builder::new(proto.parse().unwrap());
    let snow_initiator_keypair = snow_initiator_builder.generate_keypair().unwrap();

    let mut snow_initiator = snow_initiator_builder
        .local_private_key(&snow_initiator_keypair.private)
        .unwrap()
        .build_initiator()
        .unwrap();

    // ── Our responder setup (no pre-messages: neither static pre-known) ──
    hiss::noise! { pub XX<P256, ChaChaPoly, Sha512> { -> e <- e, ee, s, es -> s, se } }

    // msg1: -> e (snow initiator sends)
    let mut msg1 = [0u8; 256];
    let msg1_len = snow_initiator.write_message(&[], &mut msg1).unwrap();

    // Our responder reads msg1.
    let r_hs = XX::responder(EphemeralOnly::new(rand::make_rng::<StdRng>()), &[])
        .read_message_1(exact(&msg1[..msg1_len]))
        .unwrap();

    // msg2: <- e, ee, s, es (our responder sends; its static is encrypted)
    let (msg2, r_hs) = r_hs.write_message_2(responder_static).unwrap();

    let mut buf = [0u8; 256];
    snow_initiator.read_message(&msg2, &mut buf).unwrap();

    assert_eq!(
        snow_initiator.get_remote_static().unwrap(),
        responder_pub.to_bytes(),
    );

    // msg3: -> s, se (snow initiator sends; its static is encrypted)
    let mut msg3 = [0u8; 256];
    let msg3_len = snow_initiator.write_message(&[], &mut msg3).unwrap();

    // Our responder reads msg3; the `s` token reveals the initiator static.
    let mut r_transport = r_hs.read_message_3(exact(&msg3[..msg3_len])).unwrap();

    assert_eq!(
        r_transport.remote_static().unwrap().to_bytes(),
        snow_initiator_keypair.public.as_slice(),
    );

    assert_eq!(r_transport.session_id().as_ref().len(), 64);
    assert_eq!(
        r_transport.session_id().as_ref(),
        snow_initiator.get_handshake_hash(),
    );

    let mut snow_initiator = snow_initiator.into_transport_mode().unwrap();

    // Transport: bidirectional exchange.
    let plaintext = b"hello from snow XX/SHA512 initiator";
    let mut ct = [0u8; 256];
    let ct_len = snow_initiator.write_message(plaintext, &mut ct).unwrap();
    let mut pt = [0u8; 256];
    let pt_len = r_transport.receive(&ct[..ct_len], &mut pt).unwrap();
    assert_eq!(&pt[..pt_len], plaintext);

    let reply = b"hello from hiss XX/SHA512 responder";
    let mut ct = [0u8; 256];
    let ct_len = r_transport.send(reply, &mut ct).unwrap();
    let mut pt = [0u8; 256];
    let pt_len = snow_initiator.read_message(&ct[..ct_len], &mut pt).unwrap();
    assert_eq!(&pt[..pt_len], reply);
}
