//! `Protocol` implemented by a user type generically over the pattern with a
//! fixed curve — the shape the PQNoise family bound broke — compiles with
//! the documented remedy: bound the curve by `CurveFamily<FamilyOf<P>>`.
//! Lives in `tests/` (not only a doctest) so the MSRV gate's
//! `cargo check --all-targets` compiles it too.

use hiss::curve::CurveFamily;
use hiss::noise::pattern::{self, pq};
use hiss::noise::{
    ChaChaPoly, FamilyOf, MlKem768, PatternFamily, Protocol, Sha256, Transport, WellFormed, X25519,
};
use std::marker::PhantomData;

/// A classical application protocol: any DH pattern, one fixed suite.
struct Wrap<P>(PhantomData<P>);

impl<P: WellFormed> Protocol for Wrap<P>
where
    X25519: CurveFamily<FamilyOf<P>>,
{
    type Pattern = P;
    type Curve = X25519;
    type Cipher = ChaChaPoly;
    type Hash = Sha256;
}

/// The same over PQNoise patterns, spelled through the trait.
struct PqWrap<P>(PhantomData<P>);

impl<P: WellFormed> Protocol for PqWrap<P>
where
    MlKem768: CurveFamily<<P as PatternFamily>::Family>,
{
    type Pattern = P;
    type Curve = MlKem768;
    type Cipher = ChaChaPoly;
    type Hash = Sha256;
}

fn is_protocol<P: Protocol>() {}

/// Generic code over the wrapper names the same bound.
fn session_bytes<P: WellFormed>(t: &Transport<Wrap<P>>) -> usize
where
    X25519: CurveFamily<FamilyOf<P>>,
{
    t.session_id().as_ref().len()
}

#[test]
fn a_fixed_curve_wrapper_is_a_protocol_for_its_family() {
    is_protocol::<Wrap<pattern::XX>>();
    is_protocol::<Wrap<pattern::IKpsk1>>();
    is_protocol::<Wrap<pattern::N>>();
    is_protocol::<PqWrap<pq::PqXX>>();
    is_protocol::<PqWrap<pq::PqIKpsk1>>();
    let _: fn(&Transport<Wrap<pattern::NN>>) -> usize = session_bytes::<pattern::NN>;
}
