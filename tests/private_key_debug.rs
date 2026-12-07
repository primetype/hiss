//! Integration tests link the library built without `cfg(test)`, so this
//! sees the `Debug` a consumer gets: the private key must not print.

use hiss::curve::p256::P256r1PrivateKey;

#[test]
fn p256_private_key_debug_is_redacted() {
    let key = P256r1PrivateKey::from_bytes([0x11; 32]).unwrap();
    let shown = format!("{key:?}");
    assert_eq!(shown, "P256r1PrivateKey(..)");
}

#[test]
fn p384_private_key_debug_is_redacted() {
    let key = hiss::curve::p384::P384r1PrivateKey::from_bytes([0x11; 48]).unwrap();
    assert_eq!(format!("{key:?}"), "P384r1PrivateKey(..)");
}

#[test]
fn p521_private_key_debug_is_redacted() {
    let mut bytes = [0x11; 66];
    bytes[0] = 0x01;
    let key = hiss::curve::p521::P521r1PrivateKey::from_bytes(bytes).unwrap();
    assert_eq!(format!("{key:?}"), "P521r1PrivateKey(..)");
}

#[test]
fn mlkem_private_key_debug_is_redacted() {
    use hiss::curve::mlkem::{MlKem768PrivateKey, MlKem1024PrivateKey};
    let key = MlKem768PrivateKey::from_seed(&[0x11; 64]).unwrap();
    assert_eq!(format!("{key:?}"), "MlKem768PrivateKey(..)");
    let key = MlKem1024PrivateKey::from_seed(&[0x11; 64]).unwrap();
    assert_eq!(format!("{key:?}"), "MlKem1024PrivateKey(..)");
}

#[test]
fn mldsa_private_key_debug_is_redacted() {
    use hiss::curve::mldsa::{MlDsa65PrivateKey, MlDsa87PrivateKey};
    let key = MlDsa87PrivateKey::from_seed(&[0x11; 32]).unwrap();
    assert_eq!(format!("{key:?}"), "MlDsa87PrivateKey(..)");
    let key = MlDsa65PrivateKey::from_seed(&[0x11; 32]).unwrap();
    assert_eq!(format!("{key:?}"), "MlDsa65PrivateKey(..)");
}

#[test]
fn x25519_x448_ed25519_private_key_debug_is_redacted() {
    use hiss::curve::ed25519::SoftwareEd25519PrivateKey;
    use hiss::curve::x448::SoftwareX448PrivateKey;
    use hiss::curve::x25519::SoftwareX25519PrivateKey;
    let key = SoftwareX25519PrivateKey::from_bytes([0x11; 32]);
    assert_eq!(format!("{key:?}"), "SoftwareX25519PrivateKey { .. }");
    let key = SoftwareX448PrivateKey::from_bytes([0x11; 56]);
    assert_eq!(format!("{key:?}"), "SoftwareX448PrivateKey { .. }");
    let key = SoftwareEd25519PrivateKey::from_seed([0x11; 32]);
    assert_eq!(format!("{key:?}"), "SoftwareEd25519PrivateKey { .. }");
}

/// Not a private key, but as secret: a PSK and a DH or KEM shared secret.
#[test]
fn psk_and_shared_secret_debug_are_redacted() {
    let psk = hiss::psk::Psk::from_bytes([0x11; 32]);
    assert_eq!(format!("{psk:?}"), "Psk(..)");
    let secret = hiss::curve::SharedSecret::new([0x11; 32]);
    assert_eq!(format!("{secret:?}"), "SharedSecret(..)");
}

// ── Types that hold keys or a generator: the redacted forms ─────────

hiss::noise! {
    pub PqNN as "pqNN"<hiss::noise::MlKem768, hiss::noise::ChaChaPoly, hiss::noise::Blake2b> {
        -> e
        <- ekem
    }
}

/// A completed pqNN pair: (initiator, responder).
fn pq_nn_transports() -> (hiss::noise::Transport<PqNN>, hiss::noise::Transport<PqNN>) {
    use hiss::provider::EphemeralOnly;
    use rand::SeedableRng;
    use rand::rngs::StdRng;
    const PRO: &[u8] = b"hiss debug forms";
    let prov = |seed| EphemeralOnly::new(StdRng::seed_from_u64(seed));
    let (m1, initiator) = PqNN::initiator(prov(1), PRO).write_message_1().unwrap();
    let (m2, responder) = PqNN::responder(prov(2), PRO)
        .read_message_1(&m1)
        .unwrap()
        .write_message_2()
        .unwrap();
    (initiator.read_message_2(&m2).unwrap(), responder)
}

/// A transport and every half made from it print their type name and the
/// session id, which is public: no key, counter or peer key.
#[test]
fn transport_and_halves_debug_show_only_the_session_id() {
    use std::num::NonZeroU64;
    let (transport, other) = pq_nn_transports();
    let id = transport.session_id().to_string();
    assert_eq!(id, other.session_id().to_string());
    assert_eq!(
        format!("{transport:?}"),
        format!("Transport {{ session_id: {id}, .. }}")
    );

    let (send, recv) = transport.split();
    assert_eq!(
        format!("{send:?}"),
        format!("TransportSend {{ session_id: {id}, .. }}")
    );
    assert_eq!(
        format!("{recv:?}"),
        format!("TransportRecv {{ session_id: {id}, .. }}")
    );

    let (send, recv) = other.into_datagram();
    assert_eq!(
        format!("{send:?}"),
        format!("DatagramSend {{ session_id: {id}, .. }}")
    );
    assert_eq!(
        format!("{recv:?}"),
        format!("DatagramRecv {{ session_id: {id}, .. }}")
    );

    let (_, other) = pq_nn_transports();
    let id = other.session_id().to_string();
    let (send, recv) = other.into_datagram_with_epoch(NonZeroU64::new(4).unwrap());
    assert_eq!(
        format!("{send:?}"),
        format!("DatagramSend {{ session_id: {id}, .. }}")
    );
    assert_eq!(
        format!("{recv:?}"),
        format!("DatagramRecv {{ session_id: {id}, .. }}")
    );
}

/// The providers print their type name only, whatever they hold, and the
/// protocol descriptor its type name, with no bound on its parameters.
#[test]
fn providers_and_descriptor_debug_show_only_the_type_name() {
    use hiss::provider::{EphemeralOnly, SharedKem};
    use rand::SeedableRng;
    use rand::rngs::StdRng;
    let provider = EphemeralOnly::new(StdRng::seed_from_u64(1));
    assert_eq!(format!("{provider:?}"), "EphemeralOnly { .. }");
    let shared = SharedKem::new(provider);
    assert_eq!(format!("{shared:?}"), "SharedKem { .. }");
    let descriptor = hiss::noise::Noise::<(), (), (), ()>::new();
    assert_eq!(format!("{descriptor:?}"), "Noise");
}

/// A struct that holds a session derives `Debug`.
#[test]
fn a_struct_holding_a_session_derives_debug() {
    #[derive(Debug)]
    #[allow(dead_code)]
    struct Connection {
        transport: hiss::noise::Transport<PqNN>,
        provider: hiss::provider::EphemeralOnly<rand::rngs::StdRng>,
    }
    use rand::SeedableRng;
    let (transport, _) = pq_nn_transports();
    let id = transport.session_id().to_string();
    let connection = Connection {
        transport,
        provider: hiss::provider::EphemeralOnly::new(rand::rngs::StdRng::seed_from_u64(1)),
    };
    assert_eq!(
        format!("{connection:?}"),
        format!(
            "Connection {{ transport: Transport {{ session_id: {id}, .. }}, \
             provider: EphemeralOnly {{ .. }} }}"
        )
    );
}

/// The Apple provider prints its namespace, which is a label; its P-256 key
/// handle is `Debug` too (not built here: making one calls the Security
/// framework).
#[cfg(any(target_os = "macos", target_os = "ios"))]
#[test]
fn apple_provider_debug_shows_only_the_namespace() {
    fn is_debug<T: std::fmt::Debug>() {}
    is_debug::<hiss::provider::apple::P256r1PrivateKey>();
    let provider = hiss::provider::AppleSecureEnclave::new("com.example.debug");
    assert_eq!(
        format!("{provider:?}"),
        "AppleSecureEnclave { namespace: \"com.example.debug\" }"
    );
}
