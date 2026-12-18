//! `shared/vectors/zk_v2.json`: the BN254 operations on exact-width bytes and SP1 Groth16, each case with the outcome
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
    ZkBoolResult, ZkFailure, ZkGroth16Failure, ZkGroth16Result, ZkPointResult, ZkVectors,
};
use dilf4s_proofs::zk::groth16::{
    Groth16Error, Groth16ErrorKind, Groth16KeyPoint, Groth16MalformedReason, Groth16Subject, sp1, wrong_width,
};
use dilf4s_proofs::zk::{self, ZkError, ZkErrorKind};

fn vectors() -> ZkVectors {
    load("zk_v2.json")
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

/// Every `groth16` row: the key built from its points as bytes (`VerifyingKey::from_slices`, every width first), then
/// the proof verified for the row's inputs, the outcome the row's whole result.
#[test]
fn groth16_under_a_key_built_from_its_points() {
    use dilf4s_proofs::zk::groth16::{VerifyingKey, verify};
    let v = vectors();
    assert_eq!(v.groth16.len(), 17);
    for c in v.groth16 {
        let ic: Vec<Vec<u8>> = c.key.ic.iter().map(|p| bytes(p)).collect();
        let ic: Vec<&[u8]> = ic.iter().map(Vec::as_slice).collect();
        let inputs: Vec<[u8; 32]> = c.inputs.iter().map(|x| bytes(x).try_into().unwrap()).collect();
        let (alpha, beta, gamma, delta) =
            (bytes(&c.key.alpha), bytes(&c.key.beta), bytes(&c.key.gamma), bytes(&c.key.delta));
        let r = VerifyingKey::from_slices(&alpha, &beta, &gamma, &delta, &ic)
            .and_then(|vk| verify(&vk, &bytes(&c.proof), &inputs));
        assert_eq!(outcome(&r), c.result, "{}: {r:?}", c.name);
    }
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
        assert!(pinned.contains(&k), "no zk_v2.json row pins {k:?}");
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
