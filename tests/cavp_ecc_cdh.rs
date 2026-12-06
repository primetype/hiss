//! NIST CAVP ECC CDH primitive vectors for P-384 and P-521, through the
//! public API: for each of the 25 vectors per curve, `dIUT` must import as
//! a private key whose public key is `(QIUTx, QIUTy)`, the peer point
//! `(QCAVSx, QCAVSy)` must parse, and the agreement must give `ZIUT`.
//!
//! Vendored under `tests/vectors/cavp/` (see its `PROVENANCE.md`), in the
//! repository only: the published crate leaves `tests/vectors/` out, and a
//! test run from it checks nothing here (see `tests/common/vectors.rs`).

mod common;

use hiss::curve::p384::{P384r1PrivateKey, P384r1PublicKey};
use hiss::curve::p521::{P521r1PrivateKey, P521r1PublicKey};

const P384: &str = "cavp/KAS_ECC_CDH_PrimitiveTest_P-384.txt";
const P521: &str = "cavp/KAS_ECC_CDH_PrimitiveTest_P-521.txt";

struct Vector {
    count: u32,
    qcavs_x: Vec<u8>,
    qcavs_y: Vec<u8>,
    d_iut: Vec<u8>,
    qiut_x: Vec<u8>,
    qiut_y: Vec<u8>,
    ziut: Vec<u8>,
}

/// Parse one section; every value is narrowed to `width` bytes, which
/// strips the P-521 file's two leading zero bytes (and asserts they are
/// zero).
fn parse(text: &str, section: &str, width: usize) -> Vec<Vector> {
    let narrow = |hex_str: &str| -> Vec<u8> {
        let raw = hex::decode(hex_str).expect("hex");
        assert!(raw.len() >= width, "value narrower than {width} bytes");
        let (pad, tail) = raw.split_at(raw.len() - width);
        assert!(pad.iter().all(|&b| b == 0), "non-zero padding");
        tail.to_vec()
    };
    let mut lines = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'));
    assert_eq!(lines.next(), Some(section));
    let mut out = Vec::new();
    while let Some(line) = lines.next() {
        let count = line
            .strip_prefix("COUNT = ")
            .expect("COUNT")
            .parse()
            .unwrap();
        let mut field = |name: &str| {
            let l = lines.next().expect("field");
            narrow(
                l.strip_prefix(name)
                    .and_then(|r| r.strip_prefix(" = "))
                    .expect(name),
            )
        };
        out.push(Vector {
            count,
            qcavs_x: field("QCAVSx"),
            qcavs_y: field("QCAVSy"),
            d_iut: field("dIUT"),
            qiut_x: field("QIUTx"),
            qiut_y: field("QIUTy"),
            ziut: field("ZIUT"),
        });
    }
    out
}

fn sec1(x: &[u8], y: &[u8]) -> Vec<u8> {
    [&[0x04][..], x, y].concat()
}

#[test]
fn cavp_ecc_cdh_p384() {
    let Some(text) = common::vectors::read_to_string(P384) else {
        return;
    };
    let vectors = parse(&text, "[P-384]", 48);
    assert_eq!(vectors.len(), 25);
    for v in &vectors {
        let sk = P384r1PrivateKey::from_bytes(v.d_iut.clone().try_into().unwrap()).unwrap();
        assert_eq!(
            &sk.public().to_bytes()[..],
            &sec1(&v.qiut_x, &v.qiut_y)[..],
            "COUNT {}",
            v.count
        );
        let peer = P384r1PublicKey::from_bytes(&sec1(&v.qcavs_x, &v.qcavs_y)).unwrap();
        assert_eq!(
            &sk.dh(&peer).unwrap().as_bytes()[..],
            &v.ziut[..],
            "COUNT {}",
            v.count
        );
    }
}

#[test]
fn cavp_ecc_cdh_p521() {
    let Some(text) = common::vectors::read_to_string(P521) else {
        return;
    };
    let vectors = parse(&text, "[P-521]", 66);
    assert_eq!(vectors.len(), 25);
    for v in &vectors {
        let sk = P521r1PrivateKey::from_bytes(v.d_iut.clone().try_into().unwrap()).unwrap();
        assert_eq!(
            &sk.public().to_bytes()[..],
            &sec1(&v.qiut_x, &v.qiut_y)[..],
            "COUNT {}",
            v.count
        );
        let peer = P521r1PublicKey::from_bytes(&sec1(&v.qcavs_x, &v.qcavs_y)).unwrap();
        assert_eq!(
            &sk.dh(&peer).unwrap().as_bytes()[..],
            &v.ziut[..],
            "COUNT {}",
            v.count
        );
    }
}
