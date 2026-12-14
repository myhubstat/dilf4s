//! The verification side of `shared/vectors/signing_v3.json`, without the `sign` feature (the SP1 guest's build):
//! every committed signature and proof of possession verifies, and every `verification` verdict is reproduced.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::std_instead_of_alloc,
    clippy::std_instead_of_core,
    reason = "tests fail by panicking, and run with std"
)]

#[path = "../../core/tests/common/mod.rs"]
mod common;

use common::{bytes, load};
use dilf4s_core::generated::signing_vectors::{
    CryptoRefusal, KeyDecodingCase, KeyDecodingResult, KeyPart, KeyRefusalError, PathIndices, PathResult,
    SigningVectors, VerificationCase, VerificationPart, VerificationRefusal, VerificationResult,
};
use dilf4s_signing::keys::path;
use dilf4s_signing::{
    CryptoBackendOperation, CryptoError, CryptoErrorKind, CryptoSubject, KeyError, PathRefusal, SchemeId, bls, ecdsa,
    ed25519, ristretto255, schnorr,
};

/// A verification refusal as the row records it: the part and the whole error.
fn refusal(part: VerificationPart, e: &CryptoError) -> VerificationResult {
    VerificationResult::VerificationRefusal(VerificationRefusal { part, error: e.clone() })
}

/// Decodes just the verifying key of a scheme: a malformed one never verifies.
fn key_decodes(id: SchemeId, key: &[u8]) -> Result<(), CryptoError> {
    match id {
        SchemeId::Ed25519 | SchemeId::Ed25519Strict | SchemeId::Ed25519Libsodium => {
            ed25519::VerifyingKey::from_bytes(key).map(|_| ())
        }
        SchemeId::P256Ecdsa => ecdsa::p256::VerifyingKey::from_bytes(key).map(|_| ()),
        SchemeId::Secp256k1Ecdsa => ecdsa::secp256k1::VerifyingKey::from_bytes(key).map(|_| ()),
        SchemeId::Bip340 => schnorr::bip340::VerifyingKey::from_bytes(key).map(|_| ()),
        SchemeId::TaggedSchnorr => schnorr::tagged::VerifyingKey::from_bytes(key).map(|_| ()),
        SchemeId::Ristretto255Schnorr => ristretto255::VerifyingKey::from_bytes(key).map(|_| ()),
        SchemeId::BlsPop => bls::VerifyingKey::from_bytes(key).map(|_| ()),
    }
}

/// The part a verification refusal names, by its typed subject (`InvalidKey` is always the key's), or none for a
/// refusal no raw verification gives.
const fn part(e: &CryptoError) -> Option<VerificationPart> {
    match e {
        CryptoError::InvalidKey { .. } => Some(VerificationPart::VerifyingKey),
        CryptoError::InvalidEncoding { subject, .. } => match subject {
            CryptoSubject::VerifyingKey { .. } => Some(VerificationPart::VerifyingKey),
            CryptoSubject::Bip340Message => Some(VerificationPart::Message),
            CryptoSubject::Signature { .. } => Some(VerificationPart::Signature),
            CryptoSubject::SigningKey { .. }
            | CryptoSubject::Bip340AuxiliaryRandomness
            | CryptoSubject::NonceRandomness
            | CryptoSubject::RistrettoSeed
            | CryptoSubject::BlsAggregate
            | CryptoSubject::HashToCurveDst
            | CryptoSubject::EcrecoverDigest
            | CryptoSubject::EcrecoverSignature => None,
        },
        CryptoError::BackendFailure { .. } => None,
    }
}

/// Why a row does not hold, with what it gave. `MalformedKeyVerified` and `NoPart` are not reached from a row while the
/// SDK is consistent (a malformed key is refused before any verdict, and a raw verification refuses only with an error
/// that names its part), so `the_harness_names_its_misses_by_type` reaches them through [`verdict`].
#[derive(Debug, PartialEq)]
enum Miss {
    /// The row names no scheme this SDK has.
    UnknownScheme { name: String },
    /// The key does not decode, yet the verification gave a verdict.
    MalformedKeyVerified { key: CryptoError, verdict: bool },
    /// The verification refused with an error that names no part of a verification.
    NoPart(CryptoError),
    /// The verification gives another result than the row's.
    Verification { expected: VerificationResult, actual: VerificationResult },
    /// The key decoding gives another result than the row's.
    KeyDecoding { expected: KeyDecodingResult, actual: KeyDecodingResult },
}

/// A `verification` row's result, or why it has none: a refusal names its part by its subject, and with several
/// faults, the first in conformance.md section 5's order.
fn verification(c: &VerificationCase) -> Result<VerificationResult, Miss> {
    let id = SchemeId::from_name(&c.scheme).ok_or_else(|| Miss::UnknownScheme { name: c.scheme.clone() })?;
    let (key, message, signature) = (bytes(&c.verifying_key), bytes(&c.message), bytes(&c.signature));
    verdict(key_decodes(id, &key), id.verify_bytes(&key, &message, &signature))
}

/// The result a verification gives, from the key's decoding and the verification itself.
fn verdict(key: Result<(), CryptoError>, verified: Result<bool, CryptoError>) -> Result<VerificationResult, Miss> {
    match (key, verified) {
        (Err(key), Ok(verdict)) => Err(Miss::MalformedKeyVerified { key, verdict }),
        (_, Err(e)) => part(&e).map(|p| refusal(p, &e)).ok_or(Miss::NoPart(e)),
        (Ok(()), Ok(true)) => Ok(VerificationResult::Valid),
        (Ok(()), Ok(false)) => Ok(VerificationResult::Invalid),
    }
}

/// A `verification` row against its result.
fn verification_holds(c: &VerificationCase) -> Result<(), Miss> {
    let actual = verification(c)?;
    if actual == c.result { Ok(()) } else { Err(Miss::Verification { expected: c.result.clone(), actual }) }
}

/// A verifying-key `keyDecoding` row against its result.
fn key_decoding_holds(c: &KeyDecodingCase) -> Result<(), Miss> {
    let id = SchemeId::from_name(&c.scheme).ok_or_else(|| Miss::UnknownScheme { name: c.scheme.clone() })?;
    let actual = key_decodes(id, &bytes(&c.bytes)).map_or_else(
        |error| KeyDecodingResult::CryptoRefusal(CryptoRefusal { error }),
        |()| KeyDecodingResult::Accepted,
    );
    if actual == c.result { Ok(()) } else { Err(Miss::KeyDecoding { expected: c.result.clone(), actual }) }
}

/// The harness names each miss by type, with what it compared: a row against another result, a scheme no SDK has, and
/// the verdicts no consistent SDK gives.
#[test]
fn the_harness_names_its_misses_by_type() {
    let v: SigningVectors = load("signing_v3.json");
    let valid = v.verification.iter().find(|c| c.result == VerificationResult::Valid).unwrap();
    assert_eq!(verification_holds(valid), Ok(()));
    let unknown = VerificationCase { scheme: String::from("Ed448"), ..valid.clone() };
    assert_eq!(verification_holds(&unknown), Err(Miss::UnknownScheme { name: String::from("Ed448") }));
    let against = VerificationCase { result: VerificationResult::Invalid, ..valid.clone() };
    let miss = Miss::Verification { expected: VerificationResult::Invalid, actual: VerificationResult::Valid };
    assert_eq!(verification_holds(&against), Err(miss));

    let rows = || v.key_decoding.iter().filter(|c| c.part == KeyPart::VerifyingKey);
    let accepted = rows().find(|c| c.result == KeyDecodingResult::Accepted).unwrap();
    let refused = rows().find(|c| c.result != KeyDecodingResult::Accepted).unwrap();
    assert_eq!(key_decoding_holds(accepted), Ok(()));
    let unknown = KeyDecodingCase { scheme: String::from("Ed448"), ..accepted.clone() };
    assert_eq!(key_decoding_holds(&unknown), Err(Miss::UnknownScheme { name: String::from("Ed448") }));
    let against = KeyDecodingCase { result: refused.result.clone(), ..accepted.clone() };
    let miss = Miss::KeyDecoding { expected: refused.result.clone(), actual: KeyDecodingResult::Accepted };
    assert_eq!(key_decoding_holds(&against), Err(miss));

    let key = key_decodes(SchemeId::Ed25519, &[0; 31]).unwrap_err();
    let malformed = Miss::MalformedKeyVerified { key: key.clone(), verdict: true };
    assert_eq!(verdict(Err(key), Ok(true)), Err(malformed), "a verdict on a key that does not decode");
    let backend = CryptoError::BackendFailure { operation: CryptoBackendOperation::Secp256k1Verify };
    assert_eq!(verdict(Ok(()), Err(backend.clone())), Err(Miss::NoPart(backend)), "a refusal of no part");
    assert_eq!(verdict(Ok(()), Ok(false)), Ok(VerificationResult::Invalid));
}

#[test]
fn verification_verdicts() {
    let v: SigningVectors = load("signing_v3.json");
    let failures: Vec<(&VerificationCase, Miss)> =
        v.verification.iter().filter_map(|c| verification_holds(c).err().map(|m| (c, m))).collect();
    assert!(failures.is_empty(), "{} failures:\n{failures:#?}", failures.len());
    assert_eq!(v.verification.len(), 708, "verification cases");
}

#[test]
fn every_committed_signature_verifies() {
    let v: SigningVectors = load("signing_v3.json");
    let mut count = 0;
    for scheme in &v.signing {
        let id = SchemeId::from_name(&scheme.scheme).unwrap();
        for key in &scheme.keys {
            for s in &key.signatures {
                let vk = bytes(&key.verifying_key);
                assert_eq!(
                    id.verify_bytes(&vk, &bytes(&s.message), &bytes(&s.signature)),
                    Ok(true),
                    "{} {}",
                    scheme.scheme,
                    s.message
                );
                count += 1;
            }
        }
    }
    let icarus = &v.ed25519_bip32;
    for s in &icarus.signatures {
        let vk = bytes(&icarus.address_verifying_key);
        assert_eq!(SchemeId::Ed25519.verify_bytes(&vk, &bytes(&s.message), &bytes(&s.signature)), Ok(true));
        count += 1;
    }
    assert_eq!(count, 7 * 3 * 3 + 3);
}

#[test]
fn proofs_of_possession_verify() {
    let v: SigningVectors = load("signing_v3.json");
    for p in &v.bls_pop {
        let vk = bls::VerifyingKey::from_bytes(&bytes(&p.verifying_key)).unwrap();
        let proof = bls::Signature::from_bytes(&bytes(&p.proof)).unwrap();
        assert!(bls::pop_verify(&vk, &proof));
        assert!(!bls::verify(&vk, vk.as_bytes(), &proof), "a PoP is not a message signature");
    }
    assert_eq!(v.bls_pop.len(), 3);
}

/// The coverage gate (conformance.md section 6) for `CryptoError`: every kind of the schema has a `keyDecoding` row
/// and a `verification` row, but `BackendFailure` (a JVM provider's own failure, which no SDK has), which has none. The
/// SDK's `CryptoError` is generated with those kinds, so a kind added to the schema is a variant here, and needs rows.
#[test]
fn every_signing_error_kind_has_a_row() {
    let v: SigningVectors = load("signing_v3.json");
    let exempt = |k: &CryptoErrorKind| *k == CryptoErrorKind::BackendFailure;
    for kind in CryptoErrorKind::ALL {
        let decoded = v
            .key_decoding
            .iter()
            .any(|c| matches!(&c.result, KeyDecodingResult::CryptoRefusal(r) if r.error.kind() == kind));
        let verified = v
            .verification
            .iter()
            .any(|c| matches!(&c.result, VerificationResult::VerificationRefusal(r) if r.error.kind() == kind));
        if exempt(&kind) {
            assert!(!decoded && !verified, "{kind:?} is exempt, but has a row");
        } else {
            assert!(decoded, "no keyDecoding row pins {kind:?}");
            assert!(verified, "no verification row pins {kind:?}");
        }
    }
}

/// Every `keyDecoding` row for a verifying key, its whole error: a wrong length is `InvalidEncoding`, and well-sized
/// bytes that are no key (an ECDSA key not tagged 02 or 03 among them) are `InvalidKey`, each with its reason.
#[test]
fn verifying_key_decoding() {
    let v: SigningVectors = load("signing_v3.json");
    let rows: Vec<_> = v.key_decoding.iter().filter(|c| c.part == KeyPart::VerifyingKey).collect();
    let failures: Vec<(&KeyDecodingCase, Miss)> =
        rows.iter().filter_map(|c| key_decoding_holds(c).err().map(|m| (*c, m))).collect();
    assert!(failures.is_empty(), "{} failures:\n{failures:#?}", failures.len());
    assert_eq!(rows.len(), 57, "verifying-key rows");
}

/// Every `paths` row: nothing trimmed, ASCII digits only, no empty segment or leading zero, at most ten digits and 255
/// segments; accepted paths give these indices, and a refused one is the row's whole `InvalidPath` (its refusal, and
/// the segment and its digits where the refusal names them).
#[test]
fn path_strictness() {
    let v: SigningVectors = load("signing_v3.json");
    assert_eq!(v.paths.len(), 54, "path rows");
    for c in &v.paths {
        let actual = path::parse(&c.path).map_or_else(
            |e| PathResult::KeyRefusalError(KeyRefusalError { error: KeyError::from(e) }),
            |is| {
                PathResult::PathIndices(PathIndices {
                    indices: is.into_iter().map(|i| u64::from(i.serialized())).collect(),
                })
            },
        );
        assert_eq!(actual, c.result, "path {:?}", c.path.get(..40).unwrap_or(&c.path));
    }
}

/// The coverage gate (conformance.md section 6) for `PathRefusal`: every refusal the schema lists (`ALL`) has a row,
/// and every refused row is an `InvalidPath`. The SDK's `PathRefusal` is the schema's, so every refusal it has has a
/// row too.
#[test]
fn every_path_refusal_has_a_row() {
    let v: SigningVectors = load("signing_v3.json");
    let refused: Vec<&KeyError> = v
        .paths
        .iter()
        .filter_map(|c| match &c.result {
            PathResult::KeyRefusalError(r) => Some(&r.error),
            PathResult::PathIndices(_) => None,
        })
        .collect();
    assert!(refused.iter().all(|e| matches!(e, KeyError::InvalidPath { .. })), "a paths row is not InvalidPath");
    for refusal in PathRefusal::ALL {
        assert!(
            refused.iter().any(|e| matches!(e, KeyError::InvalidPath { refusal: r, .. } if *r == refusal)),
            "no paths row pins {refusal:?}"
        );
    }
}
