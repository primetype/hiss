//! A `#[cfg(…)]` on the pattern inside `noise!` gates every item the
//! invocation generates — the pattern type, its impls, its state machines
//! and their constants — not only the type, as the other outer attributes
//! do. Before, a false `cfg` removed the type alone, and the items left
//! behind failed to build ("cannot find type").
//!
//! [`configured_out`] invokes the macro over every arm of both generators
//! (DH and KEM; marker and suite mode; plain, staged, PSK and one-way) under
//! a `cfg` that is never true: this file builds only if nothing of them is
//! left. [`configured_in`] does the same under a `cfg` that is always true,
//! and the test runs a handshake through it.

// Nothing is left to use the suite types once every item is configured out.
#[allow(dead_code, unused_imports)]
mod configured_out {
    use hiss::noise::{Blake2b, ChaChaPoly, MlKem768, P256, Sha256, X25519};

    hiss::noise! { #[cfg(any())] pub NNMarker { -> e <- e, ee } }
    hiss::noise! { #[cfg(any())] pub PqNNMarker as "pqNN" { -> e <- ekem } }
    hiss::noise! {
        /// Doc comments sit beside the `cfg`.
        #[cfg(any())]
        pub XX<X25519, ChaChaPoly, Sha256> { -> e [4] <- e, ee, s, es [4] -> s, se }
    }
    hiss::noise! {
        #[cfg(any())]
        pub IKpsk1<P256, ChaChaPoly, Sha256> { <- s ... -> e, es, s, ss, psk [8] <- e, ee, se [8] }
    }
    hiss::noise! { #[cfg(any())] pub N<X25519, ChaChaPoly, Sha256> { <- s ... -> e, es [8] } }
    hiss::noise! {
        #[cfg(any())]
        pub PqXX as "pqXX"<MlKem768, ChaChaPoly, Blake2b> { -> e <- ekem, s [8] -> skem, s [3] <- skem }
    }
    hiss::noise! {
        #[cfg(any())]
        pub PqIKpsk1 as "pqIKpsk1"<MlKem768, ChaChaPoly, Blake2b> { <- s ... -> skem, e, s, psk [8] <- ekem, skem }
    }
    hiss::noise! { #[cfg(any())] pub PqN as "pqN"<MlKem768, ChaChaPoly, Blake2b> { <- s ... -> skem [8] } }
}

mod configured_in {
    use hiss::noise::{ChaChaPoly, Sha256, X25519};

    hiss::noise! {
        #[cfg(all())]
        pub XX<X25519, ChaChaPoly, Sha256> { -> e [4] <- e, ee, s, es [4] -> s, se }
    }
}

#[test]
fn a_true_cfg_keeps_the_whole_expansion() {
    use configured_in::XX;
    use hiss::noise::X25519;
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
    let n = rt.receive(&ct[..len], &mut pt).unwrap();
    assert_eq!(&pt[..n], b"hi");
}
