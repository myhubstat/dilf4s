//! An encoder's refusal is a typed `schema-reason` (`shared/schemas/codec-errors.cddl`), spelled as the decoder's
//! `decode-reason` spells the same fault; a decode failure's path is typed steps; a refusal's wire form is the
//! generated family. Every refusal is compared whole.

#![allow(clippy::unwrap_used, clippy::panic, clippy::arithmetic_side_effects, reason = "tests fail by panicking")]

use dilf4s_core::built::{BuildError, MAX_COPIES, Step, build};
use dilf4s_core::codec::{
    Codec, Matching, Model, ModelError, SizedBytes, SizedText, TextPattern, ToCborError, U64In, VecOf,
};
use dilf4s_core::error::{
    BuildErrorKind, DecodeReason, DecodeRefusal, EncodeError, IntegerBound, NumberErrorKind, PathSegment,
    ProfilePattern, RenderErrorKind, SchemaReason,
};
use dilf4s_core::generated::hash_errors::{HashAlgorithm, HashError};
use dilf4s_core::value::MapShape;
use dilf4s_core::{BigInt, CanonicalError, DecodeFailure, NumberError, Preview, Text, Value, cbor, commitment, json};

fn mismatch(reason: SchemaReason) -> CanonicalError {
    CanonicalError::TypeMismatch { reason }
}

/// An encoder's refusal of a value outside its schema.
fn refused(reason: SchemaReason) -> ToCborError {
    ToCborError::Canonical(mismatch(reason))
}

#[test]
fn an_encoder_refuses_by_the_decoders_reason_and_payload() {
    let bytes = SizedBytes { lo: 2, hi: Some(4) };
    assert_eq!(
        bytes.encode(&vec![0u8; 5]),
        Err(refused(SchemaReason::ByteLength { actual: 5, lower: 2, upper: Some(4) }))
    );
    assert_eq!(
        bytes.decode(&Value::bytes(vec![0u8; 5])).unwrap_err().reason,
        DecodeReason::ByteLength { actual: 5, lower: 2, upper: Some(4) }
    );
    let text = SizedText { lo: 2, hi: None };
    assert_eq!(
        text.encode(&String::from("a")),
        Err(refused(SchemaReason::TextLength { actual: 1, lower: 2, upper: None }))
    );
    let array = VecOf { element: U64In { lo: 0, hi: 1 }, min: 1, max: Some(2) };
    assert_eq!(
        array.encode(&vec![0, 0, 0]),
        Err(refused(SchemaReason::ArrayLength { actual: 3, lower: 1, upper: Some(2) }))
    );
    assert_eq!(
        U64In { lo: 3, hi: 7 }.encode(&8),
        Err(refused(SchemaReason::IntegerRange {
            negative: false,
            bits: 4,
            lower: Some(IntegerBound::Exact { value: BigInt::from(3u8) }),
            upper: Some(IntegerBound::Exact { value: BigInt::from(7u8) }),
        }))
    );
    for (pattern, profile) in [
        (TextPattern::Hex, ProfilePattern::Hex),
        (TextPattern::Hex0x, ProfilePattern::Hex0x),
        (TextPattern::Decimal, ProfilePattern::Decimal),
        (TextPattern::StateKey, ProfilePattern::StateKey),
    ] {
        assert_eq!(
            Matching(pattern).encode(&String::from("Z")),
            Err(refused(SchemaReason::PatternMismatch { pattern: profile, actual: Preview::of("Z") })),
            "{pattern:?}"
        );
        assert_eq!(
            Matching(pattern).decode(&Value::text("Z")).unwrap_err().reason,
            DecodeReason::PatternMismatch { pattern: profile, actual: Preview::of("Z") },
            "the decoder's payload for the same text"
        );
    }
}

#[test]
fn a_shapes_values_are_exactly_its_keys_in_number() {
    let shape = MapShape::new(vec![Text::from("a"), Text::from("b")]).unwrap();
    assert_eq!(
        shape.map(&[Value::Null]),
        Err(mismatch(SchemaReason::ArrayLength { actual: 1, lower: 2, upper: Some(2) }))
    );
}

#[test]
fn a_scale_bound_past_the_spec_is_typed() {
    assert_eq!(
        json::parse_with_max_scale("1", json::DEFAULT_MAX_SCALE + 1),
        Err(mismatch(SchemaReason::ScaleBound { actual: 10_001, maximum: 10_000 }))
    );
}

#[test]
fn a_key_and_an_index_are_different_steps() {
    let key = DecodeFailure::new(DecodeReason::NoMapAlternative { keys: 0 }).at_key("[3]");
    let index = DecodeFailure::new(DecodeReason::NoMapAlternative { keys: 0 }).at_index(3);
    assert_eq!(key.path, vec![PathSegment::Key { key: Preview::of("[3]") }]);
    assert_eq!(index.path, vec![PathSegment::Index { index: 3 }]);
    assert_ne!(key, index);
    assert_eq!(key.to_string(), index.to_string(), "the message renders both as [3]: presentation only");
}

#[test]
fn a_decode_refusals_wire_form_keeps_16_steps_and_the_depth() {
    let failure = (0..20).fold(DecodeFailure::new(DecodeReason::NoMapAlternative { keys: 1 }), DecodeFailure::at_index);
    let steps: Vec<PathSegment> = (0..20u64).rev().map(|index| PathSegment::Index { index }).collect();
    assert_eq!(failure.path, steps);
    let wire = DecodeRefusal::Decode {
        reason: DecodeReason::NoMapAlternative { keys: 1 },
        path: steps.into_iter().take(16).collect(),
        depth: 20,
    };
    assert_eq!(failure.wire(), wire);
    assert_eq!(ModelError::Decode(failure).wire(), wire);
    let canonical = CanonicalError::TrailingBytes { offset: 1 };
    assert_eq!(ModelError::Canonical(canonical.clone()).wire(), DecodeRefusal::Canonical { cause: canonical.clone() });
    assert_eq!(
        HashError::from_cbor(&[0x01, 0x00]),
        Err(ModelError::Canonical(canonical)),
        "bytes after a value are refused before its shape"
    );
}

#[test]
fn the_budget_and_number_refusals_are_the_schemas_families() {
    let too_large = cbor::encode_within(&Value::text("abcd"), 2).unwrap_err();
    assert_eq!(EncodeError::from(too_large), EncodeError::TooLarge { limit: 2 });
    let rendered = json::render_within(&Value::text("abcd"), 2).unwrap_err();
    assert_eq!(rendered, json::RenderError::TooLarge { limit: 2 });
    assert_eq!(rendered.kind(), RenderErrorKind::TooLarge);
    let bytes = json::render_within(&Value::bytes(vec![1u8]), 100).unwrap_err();
    assert_eq!(
        bytes,
        json::RenderError::Canonical {
            cause: CanonicalError::NotJsonRepresentable { what: dilf4s_core::error::NotJson::Bytes }
        }
    );
    let zero = Value::number(&BigInt::from(1u8), &BigInt::from(0u8)).unwrap_err();
    assert_eq!(zero, NumberError::DivisionByZero);
    assert_eq!(zero.kind(), NumberErrorKind::DivisionByZero);
}

#[test]
fn a_budget_past_the_ceiling_is_refused_at_the_ceiling() {
    // shared halves: 2^70 leaves' weight saturates at 2^63 - 1, in 70 nodes of memory
    let saturated = (0..70).fold(Value::Null, |v, _| Value::array(vec![v.clone(), v]).unwrap());
    let encoding = u32::try_from(cbor::MAX_ENCODED_BYTES).unwrap();
    assert_eq!(encoding, 2_147_483_639, "2^31 - 9, in every SDK");
    let rendering = u32::try_from(json::MAX_RENDER_BYTES).unwrap();
    assert_eq!(rendering, 536_870_888, "2^29 - 24, in every SDK");
    let encoded = cbor::encoded_len_within(&saturated, usize::MAX).unwrap_err();
    assert_eq!(encoded, cbor::TooLarge { limit: cbor::MAX_ENCODED_BYTES }, "a larger limit is applied as the ceiling");
    let wire = EncodeError::from(encoded);
    assert_eq!(wire, EncodeError::TooLarge { limit: encoding }, "the limit as applied, within the schema");
    assert_eq!(EncodeError::from_cbor(&wire.to_cbor().unwrap()), Ok(wire), "the refusal round-trips");
    let rendered = json::render_within(&saturated, usize::MAX).unwrap_err();
    assert_eq!(rendered, json::RenderError::TooLarge { limit: rendering });
    assert_eq!(json::RenderError::from_cbor(&rendered.to_cbor().unwrap()), Ok(rendered));
    let tag = dilf4s_core::hash::DomainTag::new("dilf4s/test/ceiling/v1").unwrap();
    let sha256 = dilf4s_core::hash::HashAlgorithm::Sha256;
    for (form, refused) in [
        ("encode", cbor::encode(&saturated).map(drop)),
        ("value_commitment", commitment::value_commitment(&saturated).map(drop)),
        ("value_commitment_within", commitment::value_commitment_within(&saturated, usize::MAX).map(drop)),
        ("content_hash", sha256.content_hash(&tag, &saturated).map(drop)),
        ("content_hash_within", sha256.content_hash_within(&tag, &saturated, usize::MAX).map(drop)),
    ] {
        assert_eq!(
            refused,
            Err(cbor::TooLarge { limit: cbor::MAX_ENCODED_BYTES }),
            "{form}: the ceiling, never a digest"
        );
    }
}

#[test]
fn a_recipe_refuses_by_build_error() {
    assert_eq!(MAX_COPIES, 1 << 24, "MaxProofWeight, as in the Go SDK");
    let encode = |v: &Value| cbor::encode(v).unwrap();
    let leaf = encode(&Value::Null);
    assert_eq!(
        build(&leaf, &[Step::Copies(MAX_COPIES + 1)]),
        Err(BuildError::TooManyCopies { copies: MAX_COPIES + 1, limit: MAX_COPIES }),
        "refused before any copy is made"
    );
    assert_eq!(
        build(&leaf, &[Step::Copies(u64::MAX)]),
        Err(BuildError::TooManyCopies { copies: u64::MAX, limit: MAX_COPIES })
    );
    assert_eq!(build(&leaf, &[Step::Copies(2)]), Ok(Value::array(vec![Value::Null, Value::Null]).unwrap()));
    let refused = build(&[0xff], &[]).unwrap_err();
    assert_eq!(refused.kind(), BuildErrorKind::Canonical);
    assert_eq!(refused, BuildError::Canonical { cause: cbor::decode(&[0xff]).unwrap_err() });
    let template = encode(&Value::array(vec![Value::text("$"), Value::int(1)]).unwrap());
    let built = build(&encode(&Value::Null), &[Step::Wrap { template: &template, times: 2 }]).unwrap();
    let once = Value::array(vec![Value::Null, Value::int(1)]).unwrap();
    assert_eq!(
        built,
        Value::array(vec![once, Value::int(1)]).unwrap(),
        "a template wrapped twice, the value placed in it"
    );
    let leaf = build(&encode(&Value::int(5)), &[Step::Wrap { template: &encode(&Value::text("$")), times: 3 }]);
    assert_eq!(leaf, Ok(Value::int(5)), "the template \"$\" gives the value unchanged");
    let plain = build(&encode(&Value::int(5)), &[Step::Wrap { template: &encode(&Value::int(9)), times: 1 }]);
    assert_eq!(plain, Ok(Value::int(9)), "a template without \"$\" gives itself");
}

#[test]
fn a_hash_errors_message_names_the_algorithm_by_its_wire_name() {
    let e = HashError::InvalidLength { algorithm: HashAlgorithm::Sha256, expected: 32, actual: 31 };
    assert!(e.to_string().contains("SHA-256"), "{e}");
    assert!(!e.to_string().contains("Sha256"), "{e}");
}
