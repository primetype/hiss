//! The code `noise!` generates expands in the caller's module, so every name
//! it uses unqualified is resolved there. A consumer that happens to define a
//! constant, unit struct or macro under one of those names must still
//! compile. The generated code names the prelude's `Ok` and the `core`
//! macros by absolute path, and its local bindings carry a `__hiss_` prefix;
//! this module shadows the names it used to rely on, over every arm of both
//! generators (DH and KEM; plain, verifying, PSK-lookup and staged reads;
//! payloads; one-way and pending completions).
//!
//! Parameter names (`message`, `payload`, `psk`, `static_key`, `verify`, …)
//! are part of the documented signatures and stay as they are: a constant of
//! that name in the invoking module (`const verify: u8 = 0;`, say) is still a
//! conflict.
//!
//! The generic every generated state takes for its key provider is
//! `__HissCP`, so a pattern or a suite type the caller names `CP` (which the
//! generic, when it was `CP`, shadowed inside the generated impls) expands;
//! [`named_cp`] holds those.

#[allow(dead_code, unused_macros, non_upper_case_globals, non_camel_case_types)]
mod shadowed {
    // Local bindings the generated bodies used before they were prefixed: a
    // `let` cannot bind a name that resolves to a constant or unit struct.
    const cursor: usize = 0;
    const n: usize = 0;
    const buf: usize = 0;
    const tail: usize = 0;
    const next: usize = 0;
    const inner: usize = 0;
    const psk_key: usize = 0;
    const _remote_ephemeral: usize = 0;
    const _remote_static: usize = 0;
    // The prelude's `Ok`, and the `core` macros the bodies call.
    struct Ok;
    macro_rules! debug_assert_eq {
        ($($t:tt)*) => {
            compile_error!("generated code used the caller's `debug_assert_eq!`")
        };
    }
    macro_rules! assert {
        ($($t:tt)*) => {
            compile_error!("generated code used the caller's `assert!`")
        };
    }
    struct Result;
    struct Option;
    mod core {}

    // `mldsa_context!` expands here too, under the same shadowed `assert!`,
    // `Ok`, `Result`, `Option` and `core`.
    hiss::mldsa_context! {
        /// A domain declared in the shadowed module.
        pub struct ShadowedDomain = b"example.org/shadowed/v1";
    }

    use hiss::noise::{ChaChaPoly, MlKem768, MlKem1024, P256, Sha256, X25519};

    hiss::noise! { pub XX<X25519, ChaChaPoly, Sha256> { -> e [4] <- e, ee, s, es [4] -> s, se } }
    hiss::noise! {
        pub IKpsk1<P256, ChaChaPoly, Sha256> { <- s ... -> e, es, s, ss, psk [8] <- e, ee, se [8] }
    }
    hiss::noise! { pub IK<X25519, ChaChaPoly, Sha256> { <- s ... -> e, es, s, ss [8] <- e, ee, se } }
    hiss::noise! { pub N<X25519, ChaChaPoly, Sha256> { <- s ... -> e, es [8] } }
    hiss::noise! { pub K<X25519, ChaChaPoly, Sha256> { -> s <- s ... -> e, es, ss } }
    hiss::noise! {
        pub PqIK as "pqIK"<MlKem768, ChaChaPoly, Sha256> { <- s ... -> skem, e, s [8] <- ekem, skem [4] }
    }
    hiss::noise! {
        pub PqXX as "pqXX"<MlKem1024, ChaChaPoly, Sha256> { -> e <- ekem, s [8] -> skem, s [3] <- skem }
    }
    hiss::noise! {
        pub PqIKpsk1 as "pqIKpsk1"<MlKem768, ChaChaPoly, Sha256> { <- s ... -> skem, e, s, psk [8] <- ekem, skem }
    }
    hiss::noise! { pub PqN as "pqN"<MlKem768, ChaChaPoly, Sha256> { <- s ... -> skem [8] } }
    hiss::noise! { pub PqNN as "pqNN"<MlKem768, ChaChaPoly, Sha256> { -> e [4] <- ekem [4] } }

    /// One handshake through the shadowed module, so the expansion is not
    /// only type-checked but run.
    pub fn xx_round_trip() -> bool {
        use hiss::provider::{EphemeralOnly, ProviderExt};
        let mut keys = EphemeralOnly::new(rand::rng());
        let i_s = keys.generate::<X25519>().unwrap();
        let r_s = keys.generate::<X25519>().unwrap();
        let (m1, i) = XX::initiator(EphemeralOnly::new(rand::rng()), &[])
            .write_message_1(b"ping")
            .unwrap();
        let (_, r) = XX::responder(EphemeralOnly::new(rand::rng()), &[])
            .read_message_1(&m1)
            .unwrap();
        let (m2, r) = r.write_message_2(r_s, b"pong").unwrap();
        let (_, i) = i.read_message_2(&m2).unwrap();
        let (m3, mut it) = i.write_message_3(i_s).unwrap();
        let mut rt = r.read_message_3(&m3).unwrap();
        let mut ct = [0u8; 32];
        let len = it.send(b"hi", &mut ct).unwrap();
        let mut pt = [0u8; 32];
        rt.receive(&ct[..len], &mut pt)
            .map(|m| &pt[..m] == b"hi")
            .unwrap()
    }
}

/// Patterns and a suite type named `CP`, each in a module of its own so the
/// names do not collide.
#[allow(dead_code)]
mod named_cp {
    pub mod dh {
        use hiss::noise::{ChaChaPoly, Sha256, X25519};
        hiss::noise! { pub CP<X25519, ChaChaPoly, Sha256> { -> e [4] <- e, ee, s, es [4] -> s, se } }
    }
    pub mod kem {
        use hiss::noise::{ChaChaPoly, MlKem768, Sha256};
        hiss::noise! { pub CP as "pqNN"<MlKem768, ChaChaPoly, Sha256> { -> e [4] <- ekem [4] } }
    }
    pub mod suite {
        use hiss::noise::{ChaChaPoly, MlKem768 as CP, Sha256};
        hiss::noise! { pub PqNN as "pqNN"<CP, ChaChaPoly, Sha256> { -> e [4] <- ekem [4] } }
    }
}

#[test]
fn generated_code_ignores_shadowed_names() {
    assert!(shadowed::xx_round_trip());
}

/// `mldsa_context!` alone, with every name it writes shadowed in the
/// invoking module: `assert!`, `core`, `u8`, and six structs named after the
/// derives. The structs are not a collision for a derive, which is resolved
/// among macros; the macro names the derives by absolute path all the same.
/// It sits in a module of its own because shadowing `u8` also breaks
/// `noise!`'s expansion.
#[allow(dead_code, unused_macros, non_camel_case_types)]
mod shadowed_mldsa {
    struct u8;
    struct Debug;
    struct Clone;
    struct Copy;
    struct PartialEq;
    struct Eq;
    struct Hash;
    macro_rules! assert {
        ($($t:tt)*) => {
            compile_error!("`mldsa_context!` used the caller's `assert!`")
        };
    }
    mod core {}
    hiss::mldsa_context! {
        /// Everything shadowed.
        pub struct Domain = b"example.org/shadowed/v2";
    }
}

#[test]
fn mldsa_context_expands_under_shadowed_names() {
    use hiss::curve::mldsa::MlDsaContext;
    assert_eq!(
        shadowed::ShadowedDomain::CONTEXT,
        b"example.org/shadowed/v1"
    );
    assert_eq!(shadowed_mldsa::Domain::CONTEXT, b"example.org/shadowed/v2");
    let d = shadowed_mldsa::Domain;
    let e = d; // `Copy`
    assert_eq!(format!("{d:?}"), "Domain");
    assert!(d == e);
}

#[test]
fn a_pattern_or_suite_type_named_cp_expands() {
    use hiss::provider::EphemeralOnly;
    let (m1, _) = named_cp::dh::CP::initiator(EphemeralOnly::new(rand::rng()), &[])
        .write_message_1(b"ping")
        .unwrap();
    assert_eq!(m1.len(), named_cp::dh::CP::MSG1_SIZE);
    let (m1, _) = named_cp::kem::CP::initiator(EphemeralOnly::new(rand::rng()), &[])
        .write_message_1(b"ping")
        .unwrap();
    assert_eq!(m1.len(), named_cp::kem::CP::MSG1_SIZE);
    let (m1, _) = named_cp::suite::PqNN::initiator(EphemeralOnly::new(rand::rng()), &[])
        .write_message_1(b"ping")
        .unwrap();
    assert_eq!(m1.len(), named_cp::suite::PqNN::MSG1_SIZE);
}
