//! `shared/vectors/zk_v3.json`: the BN254 operations on exact-width bytes and SP1 Groth16, each case with the outcome
//! the reference gives, by kind.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::std_instead_of_alloc,
    clippy::std_instead_of_core,
    reason = "tests fail by panicking, and run with std"
)]

#[path = "../../core/tests/common/mod.rs"]
mod common;

use common::{bytes, load};
use dilf4s_core::generated::zk_vectors::{
    ZkBoolResult, ZkFailure, ZkGroth16Failure, ZkGroth16Result, ZkPointResult, ZkVectors, ZkWord,
};
use dilf4s_proofs::zk::groth16::{
    Groth16Error, Groth16ErrorKind, Groth16KeyPoint, Groth16MalformedReason, Groth16Subject, sp1, wrong_width,
};
use dilf4s_proofs::zk::{self, ZkError, ZkErrorKind};

fn vectors() -> ZkVectors {
    load("zk_v3.json")
}

fn point(r: Result<[u8; 64], ZkError>) -> ZkPointResult {
    match r {
        Ok(p) => {
            ZkPointResult::ZkPoint(dilf4s_core::generated::zk_vectors::ZkPoint { point: dilf4s_core::hex::encode(&p) })
        }
        Err(error) => ZkPointResult::ZkFailure(ZkFailure { error }),
    }
}

#[test]
fn add() {
    let v = vectors();
    assert_eq!(v.add.len(), 21);
    for c in v.add {
        assert_eq!(point(zk::add(&bytes(&c.a), &bytes(&c.b))), c.result, "{}", c.name);
    }
}

#[test]
fn mul() {
    let v = vectors();
    assert_eq!(v.mul.len(), 24);
    for c in v.mul {
        assert_eq!(point(zk::mul(&bytes(&c.point), &bytes(&c.scalar))), c.result, "{}", c.name);
    }
}

#[test]
fn pairing() {
    let v = vectors();
    assert_eq!(v.pairing.len(), 22);
    for c in v.pairing {
        let owned: Vec<(Vec<u8>, Vec<u8>)> = c.pairs.iter().map(|p| (bytes(&p.g1), bytes(&p.g2))).collect();
        let pairs: Vec<(&[u8], &[u8])> = owned.iter().map(|(a, b)| (a.as_slice(), b.as_slice())).collect();
        let got = match zk::pairing(&pairs) {
            Ok(value) => ZkBoolResult::ZkBool(dilf4s_core::generated::zk_vectors::ZkBool { value }),
            Err(error) => ZkBoolResult::ZkFailure(ZkFailure { error }),
        };
        assert_eq!(got, c.result, "{}", c.name);
    }
}

fn outcome(r: &Result<(), Groth16Error>) -> ZkGroth16Result {
    r.as_ref().map_or_else(
        |e| ZkGroth16Result::ZkGroth16Failure(ZkGroth16Failure { error: e.clone() }),
        |()| ZkGroth16Result::Verified,
    )
}

#[test]
fn sp1_groth16() {
    let v = vectors();
    assert_eq!(v.sp1_groth16.len(), 31);
    let vk = sp1::verifying_key().expect("the SP1 verifying key's points are valid");
    assert_eq!(vk.public_inputs(), 5);
    for c in v.sp1_groth16 {
        let r = sp1::verify_with(&vk, &bytes(&c.program_vkey), &bytes(&c.public_values), &bytes(&c.proof_bytes));
        assert_eq!(outcome(&r), c.result, "{}: {r:?}", c.name);
    }
}

/// A `groth16` row's input as the verifier takes it: the schema's `zk-word` is 64 hex digits, so its bytes are a 32-byte
/// word for every row that decodes.
fn word(x: &ZkWord) -> [u8; 32] {
    <[u8; 32]>::try_from(bytes(x)).unwrap_or_else(|b| panic!("zk-word {x} decoded to {} bytes", b.len()))
}

/// Every `groth16` row: the key built from its points as bytes (`VerifyingKey::from_slices`, every width first), then
/// the proof verified for the row's inputs, the outcome the row's whole result.
#[test]
fn groth16_under_a_key_built_from_its_points() {
    use dilf4s_proofs::zk::groth16::{VerifyingKey, verify};
    let v = vectors();
    assert_eq!(v.groth16.len(), 17);
    for c in v.groth16 {
        let ic: Vec<Vec<u8>> = c.key.ic.iter().map(|p| bytes(p)).collect();
        let inputs: Vec<[u8; 32]> = c.inputs.iter().map(word).collect();
        let (alpha, beta, gamma, delta) =
            (bytes(&c.key.alpha), bytes(&c.key.beta), bytes(&c.key.gamma), bytes(&c.key.delta));
        let r = VerifyingKey::from_slices(&alpha, &beta, &gamma, &delta, &ic)
            .and_then(|vk| verify(&vk, &bytes(&c.proof), &inputs));
        assert_eq!(outcome(&r), c.result, "{}: {r:?}", c.name);
    }
}

/// A `groth16` row's input of any width but 32 bytes does not fit the schema: the decoder refuses it whole, at the
/// input's path and by its length, before any reader takes it as a word or a number.
#[test]
fn a_groth16_input_is_a_32_byte_word_in_the_schema() {
    use dilf4s_core::codec::Model;
    use dilf4s_core::error::{DecodeReason, PathSegment};
    use dilf4s_core::generated::zk_vectors::ZkGroth16;
    use dilf4s_core::{DecodeFailure, Preview, Value};
    let row = vectors().groth16.into_iter().next().unwrap();
    let Value::Map(fields) = row.to_value().unwrap() else { panic!("a row is a map") };
    for digits in [2u64, 62, 66] {
        let input = Value::array(vec![Value::text("0".repeat(usize::try_from(digits).unwrap()))]).unwrap();
        let entries = fields
            .clone()
            .into_entries()
            .into_iter()
            .map(|(k, v)| if k == "inputs" { (k, input.clone()) } else { (k, v) });
        assert_eq!(
            ZkGroth16::from_value(&Value::map(entries).unwrap()),
            Err(DecodeFailure {
                path: vec![PathSegment::Key { key: Preview::of("inputs") }, PathSegment::Index { index: 0 }],
                reason: DecodeReason::TextLength { actual: digits, lower: 64, upper: Some(64) },
            }),
            "an input of {digits} hex digits"
        );
    }
    assert_eq!(ZkGroth16::from_value(&Value::Map(fields)), Ok(row), "the row as committed");
}

/// The coverage gate (conformance.md section 6) for `ZkError` and `Groth16Error`: every kind has a row. The SDK's errors
/// are generated from the schema with their kinds, so a kind added there is a variant here, and needs a row.
#[test]
fn every_zk_error_kind_has_a_row() {
    let v = vectors();
    let failures = |r: &ZkPointResult| match r {
        ZkPointResult::ZkFailure(f) => Some(f.error.kind()),
        ZkPointResult::ZkPoint(_) => None,
    };
    let mut pinned: Vec<ZkErrorKind> =
        v.add.iter().map(|c| &c.result).chain(v.mul.iter().map(|c| &c.result)).filter_map(failures).collect();
    pinned.extend(v.pairing.iter().filter_map(|c| match &c.result {
        ZkBoolResult::ZkFailure(f) => Some(f.error.kind()),
        ZkBoolResult::ZkBool(_) => None,
    }));
    for k in ZkErrorKind::ALL {
        assert!(pinned.contains(&k), "no zk_v3.json row pins {k:?}");
    }
    let refused = |r: &ZkGroth16Result| match r {
        ZkGroth16Result::ZkGroth16Failure(f) => Some(f.error.kind()),
        ZkGroth16Result::Verified => None,
    };
    for k in Groth16ErrorKind::ALL {
        assert!(v.sp1_groth16.iter().any(|c| refused(&c.result) == Some(k)), "no sp1Groth16 row has a {k:?} result");
    }
    assert!(v.sp1_groth16.iter().any(|c| c.result == ZkGroth16Result::Verified), "no sp1Groth16 row verifies");
}

#[test]
fn sp1_verify_builds_its_own_key() {
    let c = vectors().sp1_groth16.into_iter().next().unwrap();
    assert_eq!(
        sp1::verify(&bytes(&c.program_vkey), &bytes(&c.public_values), &bytes(&c.proof_bytes)),
        Ok(()),
        "{}",
        c.name
    );
}

#[test]
fn the_public_values_hash_is_below_two_to_the_253() {
    let h = sp1::hash_public_values(b"any public values");
    assert_eq!(h[0] & 0xe0, 0);
}

const G1_GEN: &str = "00000000000000000000000000000000000000000000000000000000000000010000000000000000000000000000000000000000000000000000000000000002";
const G2_GEN: &str = "198e9393920d483a7260bfb731fb5d25f1aa493335a9e71297e485b7aef312c21800deef121f1e76426a00665e5c4479674322d4f75edadd46debd5cd992f6ed090689d0585ff075ec9e99ad690c3395bc4b313370b38ef355acdadcd122975b12c85ea5db8c6deb4aab71808dcb408fe3d1e7690c43d37b4ce6cc0166fa7daa";

fn g1(h: &str) -> [u8; 64] {
    bytes(h).try_into().unwrap()
}

fn g2(h: &str) -> [u8; 128] {
    bytes(h).try_into().unwrap()
}

#[test]
fn a_verifying_key_with_an_identity_point_is_refused() {
    use dilf4s_proofs::zk::groth16::VerifyingKey;
    let (p, q, o1, o2) = (g1(G1_GEN), g2(G2_GEN), [0u8; 64], [0u8; 128]);
    assert!(VerifyingKey::from_bytes(&p, &q, &q, &q, &[p, p]).is_ok(), "finite points make a key");
    let identity =
        |point, index| Err(Groth16Error::Malformed { reason: Groth16MalformedReason::KeyIdentity { point, index } });
    for (alpha, beta, gamma, delta, ic, expected) in [
        (o1, q, q, q, [p, p], identity(Groth16KeyPoint::Alpha, None)),
        (p, o2, q, q, [p, p], identity(Groth16KeyPoint::Beta, None)),
        (p, q, o2, q, [p, p], identity(Groth16KeyPoint::Gamma, None)),
        (p, q, q, o2, [p, p], identity(Groth16KeyPoint::Delta, None)),
        (p, q, q, q, [o1, p], identity(Groth16KeyPoint::Ic, Some(0))),
        (p, q, q, q, [p, o1], identity(Groth16KeyPoint::Ic, Some(1))),
    ] {
        assert_eq!(
            VerifyingKey::from_bytes(&alpha, &beta, &gamma, &delta, &ic).map(|_| ()),
            expected,
            "an identity in the key"
        );
    }
    // the key that would accept A = P, B = Q, C = P for every input: alpha, beta, gamma and IC all the identity
    assert_eq!(
        VerifyingKey::from_bytes(&o1, &o2, &o2, &q, &[o1, o1]).map(|_| ()),
        identity(Groth16KeyPoint::Alpha, None)
    );
    assert_eq!(
        VerifyingKey::from_bytes(&p, &q, &q, &q, &[]).map(|_| ()),
        Err(Groth16Error::Malformed { reason: Groth16MalformedReason::EmptyIc })
    );
}

/// A key built from its points as bytes measures every point's width, in field order, before it decodes any: an IC point
/// of the wrong width after valid ones is refused by its index, `alpha`'s width before any IC point's, and every width
/// before the IC's count and any point's identity.
#[test]
fn a_key_from_slices_is_refused_for_its_first_width_in_field_order() {
    use dilf4s_proofs::zk::groth16::VerifyingKey;
    let (p, q) = (g1(G1_GEN), g2(G2_GEN));
    let (short, long, o1) = (&p[..63], [&p[..], &[0]].concat(), [0u8; 64]);
    let width = |subject, index, expected, actual| {
        Err(Groth16Error::Malformed { reason: Groth16MalformedReason::Width { subject, index, expected, actual } })
    };
    let built =
        |alpha: &[u8], delta: &[u8], ic: &[&[u8]]| VerifyingKey::from_slices(alpha, &q, &q, delta, ic).map(|_| ());
    assert_eq!(built(&p, &q, &[&p, &p, &p]), Ok(()), "finite points of their widths make a key");
    assert_eq!(built(&p, &q, &[&p, &p, short]), width(Groth16Subject::Ic, Some(2), 64, 63), "IC_2 after two valid");
    assert_eq!(built(&p, &q, &[&p, &long, short]), width(Groth16Subject::Ic, Some(1), 64, 65), "the first IC point");
    assert_eq!(
        built(short, &q, &[short, &long]),
        width(Groth16Subject::Alpha, None, 64, 63),
        "alpha before every IC point"
    );
    assert_eq!(built(&p, &q[..127], &[short]), width(Groth16Subject::Delta, None, 128, 127), "delta before IC_0");
    assert_eq!(
        built(&o1, &q, &[&p, short]),
        width(Groth16Subject::Ic, Some(1), 64, 63),
        "a width before alpha's identity"
    );
    assert_eq!(built(short, &q, &[]), width(Groth16Subject::Alpha, None, 64, 63), "a width before the empty IC");
    // the IC as owned points, as a vector file or the SP1 guest holds them, borrowed as given
    let owned: Vec<Vec<u8>> = vec![p.to_vec(), short.to_vec()];
    assert_eq!(
        VerifyingKey::from_slices(&p, &q, &q, &q, &owned).map(|_| ()),
        width(Groth16Subject::Ic, Some(1), 64, 63),
        "owned IC points"
    );
}

/// After the widths, a key is built from its points as given: alpha, beta, gamma and delta are decoded before any IC
/// point is read again, and each IC point is read only when its turn comes, so nothing is done for a point after the
/// first refusal. Each IC point logs its index when its bytes are read, so the log is the order of every read.
#[test]
fn a_key_from_slices_reads_no_ic_point_past_its_first_refusal() {
    use dilf4s_proofs::zk::groth16::{Groth16KeyPoint, VerifyingKey};
    use std::cell::RefCell;
    const N: usize = 1024;
    struct Logged<'a> {
        index: usize,
        bytes: &'a [u8],
        log: &'a RefCell<Vec<usize>>,
    }
    impl AsRef<[u8]> for Logged<'_> {
        fn as_ref(&self) -> &[u8] {
            self.log.borrow_mut().push(self.index);
            self.bytes
        }
    }
    let (p, q, o1, o2) = (g1(G1_GEN), g2(G2_GEN), [0u8; 64], [0u8; 128]);
    let identity =
        |point, index| Err(Groth16Error::Malformed { reason: Groth16MalformedReason::KeyIdentity { point, index } });
    let widths: Vec<usize> = (0..N).collect();
    // the reads `from_slices` makes of an IC of N points, IC_k the identity if `k` is given, and its result
    let reads = |alpha: &[u8], beta: &[u8], gamma: &[u8], delta: &[u8], k: Option<usize>| {
        let log = RefCell::new(Vec::new());
        let ic: Vec<Logged<'_>> =
            (0..N).map(|index| Logged { index, bytes: if Some(index) == k { &o1 } else { &p }, log: &log }).collect();
        let built = VerifyingKey::from_slices(alpha, beta, gamma, delta, &ic).map(|_| ());
        drop(ic);
        (built, log.into_inner())
    };
    for (alpha, beta, gamma, delta, point) in [
        (&o1[..], &q[..], &q[..], &q[..], Groth16KeyPoint::Alpha),
        (&p[..], &o2[..], &q[..], &q[..], Groth16KeyPoint::Beta),
        (&p[..], &q[..], &o2[..], &q[..], Groth16KeyPoint::Gamma),
        (&p[..], &q[..], &q[..], &o2[..], Groth16KeyPoint::Delta),
    ] {
        let (built, log) = reads(alpha, beta, gamma, delta, None);
        assert_eq!(built, identity(point, None), "{point:?} the identity");
        assert_eq!(log, widths, "{point:?} the identity: each IC point read once, in order, for its width alone");
    }
    let (built, log) = reads(&p, &q, &q, &q, Some(1));
    assert_eq!(built, identity(Groth16KeyPoint::Ic, Some(1)), "IC_1 the identity");
    assert_eq!(
        log,
        [widths.clone(), vec![0, 1]].concat(),
        "the widths, then IC_0 and IC_1 decoded, and no point after"
    );
    let (built, log) = reads(&p, &q, &q, &q, None);
    assert_eq!(built, Ok(()), "finite points make a key");
    assert_eq!(log, [widths.clone(), widths].concat(), "the widths, then each IC point decoded in order");
}

/// The proof's own checks, in zk.md section 2's order, each with its typed reason.
#[test]
fn a_proof_is_refused_for_its_first_fault_with_its_reason() {
    use dilf4s_proofs::zk::groth16::{Groth16Coordinate, Groth16InvalidReason, Groth16ProofPoint, PROOF_BYTES, verify};
    let vk = sp1::verifying_key().unwrap();
    let inputs = [[0u8; 32]; 5];
    let (p, q) = (g1(G1_GEN), g2(G2_GEN));
    let proof: Vec<u8> = [&p[..], &q[..], &p[..]].concat();
    assert_eq!(
        verify(&vk, &proof[1..], &inputs),
        Err(wrong_width(Groth16Subject::Proof, PROOF_BYTES, PROOF_BYTES - 1))
    );
    let mut b_zero = proof.clone();
    b_zero[64..192].fill(0);
    assert_eq!(
        verify(&vk, &b_zero, &inputs),
        Err(Groth16Error::InvalidProof { reason: Groth16InvalidReason::Identity { point: Groth16ProofPoint::B } })
    );
    let mut a_y = proof.clone();
    a_y[32..64].fill(0xff);
    assert_eq!(
        verify(&vk, &a_y, &inputs),
        Err(Groth16Error::Malformed {
            reason: Groth16MalformedReason::NonCanonical { coordinate: Groth16Coordinate::AY }
        })
    );
    assert_eq!(
        verify(&vk, &proof, &inputs[..4]),
        Err(Groth16Error::Malformed { reason: Groth16MalformedReason::InputCount { expected: 5, actual: 4 } })
    );
    let mut high = inputs;
    high[3] = [0xff; 32];
    assert_eq!(
        verify(&vk, &proof, &high),
        Err(Groth16Error::InvalidProof { reason: Groth16InvalidReason::InputNotInField { index: 3 } })
    );
}
