//! The generated models hold every vector file: decode then encode gives back the same canonical value, so nothing in
//! a vector file escapes its schema. This exercises the Rust emitter on records, unions with text alternatives,
//! literals, ranges and recursion.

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

mod common;

use std::collections::BTreeSet;

use common::{read_vectors, vectors_dir};
use dilf4s_core::cbor::TooLarge;
use dilf4s_core::codec::{DEFAULT_ENCODING_WEIGHT, Model, ToCborError};
use dilf4s_core::error::PathSegment;
use dilf4s_core::generated::{
    bloom_vectors, canonical_vectors, crypto, diagnostic_vectors, jlvm, jlvm_vectors, kes_vectors, merkle,
    merkle_vectors, poseidon_vectors, refusal_vectors, sigma_dilf4s_vectors, sigma_refusal_vectors, sigma_vectors,
    signing_vectors, trie_vectors, versioned_trie_vectors, vrf_vectors, zk_jlvm_vectors, zk_vectors,
};
use dilf4s_core::{DecodeFailure, Preview, Value, json};

/// Why a vector file does not round-trip through its model: the model's own refusal, kept whole. Each is reached from a
/// file: one off its schema (`a_schema_violation_names_the_failing_path`), and one past the encoder's weight budget,
/// which the decoder does not apply (`a_file_past_the_encoding_budget_fails_on_the_encoder`).
#[derive(Debug, PartialEq)]
enum RoundTripFailure {
    /// The model's decoder refuses the file.
    Decode(DecodeFailure),
    /// The decoded model's encoder refuses it.
    Encode(ToCborError),
}

fn round_trip<T: Model>(value: &Value) -> Result<Value, RoundTripFailure> {
    T::from_value(value).map_err(RoundTripFailure::Decode)?.to_value().map_err(RoundTripFailure::Encode)
}

type Check = fn(&Value) -> Result<Value, RoundTripFailure>;

const SCHEMAS: [(&str, Check); 17] = [
    ("bloom_v1.json", round_trip::<bloom_vectors::BloomVectors>),
    ("canonical_encoding_v3.json", round_trip::<canonical_vectors::CanonicalVectors>),
    ("diagnostics_v1.json", round_trip::<diagnostic_vectors::DiagnosticVectors>),
    ("jlvm_v3.json", round_trip::<jlvm_vectors::JlvmVectors>),
    ("kes_v2.json", round_trip::<kes_vectors::KesVectors>),
    ("merkle_v3.json", round_trip::<merkle_vectors::MerkleVectors>),
    ("poseidon_v1.json", round_trip::<poseidon_vectors::PoseidonVectors>),
    ("refusals_v3.json", round_trip::<refusal_vectors::RefusalVectors>),
    ("sigma_dilf4s_v2.json", round_trip::<sigma_dilf4s_vectors::SigmaDilf4sVectors>),
    ("sigma_refusals_v3.json", round_trip::<sigma_refusal_vectors::SigmaRefusalVectors>),
    ("sigma_v1.json", round_trip::<sigma_vectors::SigmaVectors>),
    ("signing_v3.json", round_trip::<signing_vectors::SigningVectors>),
    ("trie_v3.json", round_trip::<trie_vectors::TrieVectors>),
    ("versioned_trie_v3.json", round_trip::<versioned_trie_vectors::VersionedTrieVectors>),
    ("vrf_v2.json", round_trip::<vrf_vectors::VrfVectors>),
    ("zk_jlvm_v3.json", round_trip::<zk_jlvm_vectors::ZkJlvmVectors>),
    ("zk_v2.json", round_trip::<zk_vectors::ZkVectors>),
];

#[test]
fn every_vector_file_has_a_schema() {
    let present: BTreeSet<String> = std::fs::read_dir(vectors_dir())
        .expect("shared/vectors")
        .filter_map(|e| e.ok().map(|e| e.file_name().to_string_lossy().into_owned()))
        .filter(|f| std::path::Path::new(f).extension().is_some_and(|x| x == "json"))
        .collect();
    let known: BTreeSet<String> = SCHEMAS.iter().map(|(f, _)| (*f).to_owned()).collect();
    assert_eq!(present, known);
}

#[test]
fn every_vector_file_round_trips_through_its_type() {
    for (file, check) in SCHEMAS {
        let value = json::parse(&read_vectors(file)).unwrap_or_else(|e| panic!("{file}: {e}"));
        let again = check(&value).unwrap_or_else(|e| panic!("{file}: {e:?}"));
        assert_eq!(
            json::render_within(&again, usize::MAX),
            json::render_within(&value, usize::MAX),
            "{file} changes on a round trip"
        );
    }
}

#[test]
fn a_schema_violation_names_the_failing_path() {
    let Value::Map(file) = json::parse(&read_vectors("merkle_v3.json")).expect("JSON") else { panic!("a map") };
    let not_hex = Value::array(vec![Value::text("zz")]).expect("an array");
    let entries =
        file.into_entries().into_iter().map(|(k, v)| if k == "leaves" { (k, not_hex.clone()) } else { (k, v) });
    let value = Value::map(entries).expect("a map");
    let failure = merkle_vectors::MerkleVectors::from_value(&value).expect_err("not hex");
    assert_eq!(
        failure.path,
        vec![PathSegment::Key { key: Preview::of("leaves") }, PathSegment::Index { index: 0 }],
        "{failure}"
    );
    assert!(failure.to_string().starts_with("leaves.[0]: "), "{failure}");
    assert_eq!(
        round_trip::<merkle_vectors::MerkleVectors>(&value),
        Err(RoundTripFailure::Decode(failure)),
        "the round trip keeps the decoder's refusal whole"
    );
}

/// `from_value` decodes a value of any weight, and the encoder builds within [`DEFAULT_ENCODING_WEIGHT`] (2^24): a file
/// heavier than that, here by one leaf of 2^24 hex digits, decodes and is refused as it is encoded, the refusal whole.
#[test]
fn a_file_past_the_encoding_budget_fails_on_the_encoder() {
    let Value::Map(file) = json::parse(&read_vectors("merkle_v3.json")).expect("JSON") else { panic!("a map") };
    let heavy = Value::array(vec![Value::text("00".repeat(1 << 23))]).expect("an array");
    let entries = file.into_entries().into_iter().map(|(k, v)| if k == "leaves" { (k, heavy.clone()) } else { (k, v) });
    let value = Value::map(entries).expect("a map");
    assert!(value.weight() > DEFAULT_ENCODING_WEIGHT, "the file weighs {}", value.weight());
    let limit = usize::try_from(DEFAULT_ENCODING_WEIGHT).unwrap();
    assert_eq!(
        round_trip::<merkle_vectors::MerkleVectors>(&value),
        Err(RoundTripFailure::Encode(ToCborError::TooLarge(TooLarge { limit }))),
        "the round trip keeps the encoder's refusal whole"
    );
}

#[test]
fn unions_select_by_keys_and_text() {
    use trie_vectors::{TrieLookupResult, TriePresent};
    let present = TrieLookupResult::TriePresent(TriePresent { present: "00ff".to_owned() });
    let value = present.to_value().expect("encodes");
    assert_eq!(json::render_within(&value, usize::MAX).expect("renders"), r#"{"present":"00ff"}"#);
    assert_eq!(TrieLookupResult::from_value(&value), Ok(present));
    let absent = TrieLookupResult::Absent.to_value().expect("encodes");
    assert_eq!(json::render_within(&absent, usize::MAX).expect("renders"), r#""absent""#);
    assert_eq!(TrieLookupResult::from_value(&Value::text("notCovered")), Ok(TrieLookupResult::NotCovered));
    assert!(TrieLookupResult::from_value(&Value::text("other")).is_err());
}

#[test]
fn an_encoder_refuses_what_its_decoder_would_reject() {
    let inclusion = merkle::MerkleInclusion { index: 1 << 63, size: 1, path: vec![] };
    assert!(inclusion.to_value().is_err(), "tree indices stop at 2^63 - 1");
    let vector = canonical_vectors::CanonicalDigest {
        algorithm: "SHA-256".to_owned(),
        message: "0A".to_owned(),
        digest: String::new(),
    };
    assert!(vector.to_value().is_err(), "hex is lowercase");
    let signature = Value::bytes(vec![0u8; 63]);
    assert!(dilf4s_core::codec::Codec::decode(&crypto::ED25519_SIGNATURE, &signature).is_err());
}

#[test]
fn a_recursive_model_round_trips_through_cbor() {
    let program = r#"{"jlvm":1,"expr":{"op":"+","args":[{"lit":1},{"var":"x","default":{"path":{"lit":"y"}}},{"map":{"k":{}}}]}}"#;
    let parsed = jlvm::JlvmProgram::from_json(program).expect("a program");
    let bytes = parsed.to_cbor().expect("encodes");
    assert_eq!(jlvm::JlvmProgram::from_cbor(&bytes), Ok(parsed));
}

#[test]
fn encoding_a_model_nested_past_the_depth_limit_is_a_typed_error() {
    use jlvm::{JlvmExpr, JlvmNull, JlvmVarAt};
    let mut expr = JlvmExpr::JlvmNull(JlvmNull);
    for _ in 0..20_000 {
        expr = JlvmExpr::JlvmVarAt(JlvmVarAt { path: Box::new(expr), default: None });
    }
    // run on a thread with a known, modest stack, as a caller's might be; the model drops there, as deep as it is
    let refusal = std::thread::Builder::new()
        .stack_size(1 << 20)
        .spawn(move || expr.to_value().err())
        .expect("a thread")
        .join()
        .expect("no stack overflow");
    assert_eq!(refusal, Some(ToCborError::Canonical(dilf4s_core::error::CanonicalError::DepthExceeded { limit: 256 })));
}

/// A caller builds a `JlvmExpr` as deep as it likes: one 20,000 deep is cloned, compared and dropped on a modest stack,
/// each walk keeping its own, and formatted 16 levels deep (conformance.md section 4).
#[test]
fn a_model_nested_past_the_depth_limit_is_cloned_compared_formatted_and_dropped() {
    use jlvm::{JlvmExpr, JlvmLit, JlvmNull, JlvmVarAt};
    fn chain(n: usize, bottom: JlvmExpr) -> JlvmExpr {
        (0..n).fold(bottom, |e, _| JlvmExpr::JlvmVarAt(JlvmVarAt { path: Box::new(e), default: None }))
    }
    let outcome = std::thread::Builder::new()
        .stack_size(1 << 20)
        .spawn(|| {
            let deep = chain(20_000, JlvmExpr::JlvmNull(JlvmNull));
            let copy = deep.clone();
            let other = chain(20_000, JlvmExpr::JlvmLit(JlvmLit { lit: Value::Bool(true) }));
            let shown = format!("{deep:?}");
            let pretty = format!("{deep:#?}");
            (copy == deep, other == deep, shown, pretty.lines().count())
        })
        .expect("a thread")
        .join()
        .expect("no stack overflow");
    let (equal, unequal, shown, pretty_lines) = outcome;
    assert!(equal, "a clone equals its original");
    assert!(!unequal, "chains that differ at the bottom differ");
    // 16 levels shown, as derived `Debug` shows them, and the 17th elided
    let level = "JlvmVarAt(JlvmVarAt { path: ";
    assert_eq!(shown, format!("{}…{}", level.repeat(16), ", default: None })".repeat(16)));
    assert_eq!(pretty_lines, 16 * 5 + 1, "each level adds five lines in the alternate form, then `…`");
}

#[test]
fn a_sigma_proposition_nested_past_the_depth_limit_is_cloned_compared_formatted_and_dropped() {
    use sigma_vectors::{SigmaProposition, SigmaType};
    fn node(kind: SigmaType, children: Option<Vec<SigmaProposition>>) -> SigmaProposition {
        SigmaProposition { r#type: kind, pk: None, g: None, h: None, u: None, v: None, k: None, children }
    }
    fn chain(n: usize, bottom: SigmaProposition) -> SigmaProposition {
        (0..n).fold(bottom, |p, _| node(SigmaType::And, Some(vec![p])))
    }
    let outcome = std::thread::Builder::new()
        .stack_size(1 << 20)
        .spawn(|| {
            let deep = chain(20_000, node(SigmaType::Dlog, None));
            let copy = deep.clone();
            // the deepest node holds no children, against an empty list of them
            let other = chain(20_000, node(SigmaType::Dlog, Some(Vec::new())));
            (copy == deep, other == deep, format!("{deep:?}"))
        })
        .expect("a thread")
        .join()
        .expect("no stack overflow");
    let (equal, unequal, shown) = outcome;
    assert!(equal, "a clone equals its original");
    assert!(!unequal, "chains that differ at the bottom differ");
    let level = "SigmaProposition { type: And, pk: None, g: None, h: None, u: None, v: None, k: None, children: Some([";
    assert_eq!(shown, format!("{}…{}", level.repeat(16), "]) }".repeat(16)));
}

#[test]
fn cddl_integers_follow_rfc_8610() {
    // `uint` is major type 0 (up to 2^64 - 1); a wider integer needs an explicit range in the schema
    let bits = |n: dilf4s_core::BigInt| {
        Value::map(vec![
            ("bits".to_owned(), Value::integer(n).expect("a 65-bit integer")),
            ("bytes".to_owned(), Value::text("")),
        ])
        .expect("a map")
    };
    let max = (dilf4s_core::BigInt::from(1u8) << 64u32) - 1u8;
    assert!(trie_vectors::TrieBits::from_value(&bits(max.clone())).is_ok(), "2^64 - 1 is a uint");
    assert!(trie_vectors::TrieBits::from_value(&bits(max + 1u8)).is_err(), "2^64 is not a uint");
    assert!(trie_vectors::TrieBits::from_value(&bits((-1).into())).is_err(), "-1 is not a uint");
}
