//! Error families have the generated codec every model has (docs/specs/conformance.md section 6): a map of the kind's
//! `"kind"` and fields, decoded by its kind first. A preview decodes only as `Preview::of` could have built it, and a
//! decode failure's reason is typed.

#![allow(clippy::unwrap_used, clippy::panic, reason = "tests fail by panicking")]

extern crate alloc;

use dilf4s_core::codec::{
    Codec, Encoding, Model, Previewed, ToCborError, enum_case, kind_of, select, select_alternative,
};
use dilf4s_core::error::{CanonicalErrorKind, CodecMisuse, ProfilePattern};
use dilf4s_core::error::{
    DecodeReason, DecodeRefusal, IntegerBound, NumberBound, PathSegment, PreviewRefusal, ValueKind,
};
use dilf4s_core::generated::refusal_vectors::{RefusalMode, RefusalOutcome};
use dilf4s_core::generated::trie::TrieChildren;
use dilf4s_core::preview::MAX_DECODED_LENGTH;
use dilf4s_core::{BigInt, CanonicalError, DecodeFailure, Preview, Value, json};

/// The canonical value of canonical JSON text.
fn value(text: &str) -> Value {
    json::parse(text).unwrap()
}

/// `x` encodes to the canonical value of `text`, and reads back from it, from its CBOR and from its JSON.
fn round_trips<T: Model + PartialEq + core::fmt::Debug>(x: &T, text: &str) {
    let v = x.to_value().unwrap();
    assert_eq!(v, value(text), "{x:?} encodes as {text}");
    assert_eq!(&T::from_value(&v).unwrap(), x, "{text} decodes back");
    assert_eq!(&T::from_cbor(&x.to_cbor().unwrap()).unwrap(), x, "{text} through CBOR");
    assert_eq!(&T::from_json(&json::render_within(&v, 1 << 16).unwrap()).unwrap(), x, "{text} through JSON");
}

/// The failure at `path` (each a key) for `reason`.
fn failure(reason: DecodeReason, path: &[&str]) -> DecodeFailure {
    DecodeFailure { path: path.iter().map(|k| PathSegment::Key { key: Preview::of(k) }).collect(), reason }
}

#[test]
fn a_family_encodes_as_its_kind_and_fields_and_reads_back() {
    round_trips(&CanonicalError::UnpairedSurrogate, r#"{"kind":"UnpairedSurrogate"}"#);
    round_trips(
        &CanonicalError::DuplicateKey { key: Preview::of(&"k".repeat(40)) },
        &format!(r#"{{"kind":"DuplicateKey","key":{{"head":"{}","length":40}}}}"#, "k".repeat(32)),
    );
    round_trips(
        &CanonicalError::InvalidNumber {
            length: Some(5),
            offset: None,
            bound: Some(NumberBound::Digits { digits: 1001, limit: 1000 }),
        },
        r#"{"kind":"InvalidNumber","length":5,"bound":{"kind":"Digits","digits":1001,"limit":1000}}"#,
    );
    round_trips(
        &IntegerBound::Exact { value: -(BigInt::from(1u8) << 128u32) },
        &format!(r#"{{"kind":"Exact","value":{}}}"#, -(BigInt::from(1u8) << 128u32)),
    );
    round_trips(&IntegerBound::Wide { negative: true, bits: 33219 }, r#"{"kind":"Wide","negative":true,"bits":33219}"#);
    round_trips(
        &DecodeReason::ExpectedType { expected: vec![ValueKind::Map, ValueKind::Text], actual: ValueKind::Int },
        r#"{"kind":"ExpectedType","expected":["map","text"],"actual":"int"}"#,
    );
    round_trips(
        &DecodeRefusal::Decode {
            reason: DecodeReason::MissingKey { key: Preview::of("root") },
            path: vec![PathSegment::Key { key: Preview::of("a") }, PathSegment::Index { index: 3 }],
            depth: 2,
        },
        r#"{"kind":"Decode","reason":{"kind":"MissingKey","key":{"head":"root","length":4}},
            "path":[{"kind":"Key","key":{"head":"a","length":1}},{"kind":"Index","index":3}],"depth":2}"#,
    );
    round_trips(
        &DecodeRefusal::Canonical { cause: CanonicalError::DepthExceeded { limit: 256 } },
        r#"{"kind":"Canonical","cause":{"kind":"DepthExceeded","limit":256}}"#,
    );
}

#[test]
fn a_bounded_array_is_held_within_its_bounds() {
    let empty = value(r#"{"kind":"ExpectedType","expected":[],"actual":"int"}"#);
    assert_eq!(
        DecodeReason::from_value(&empty).unwrap_err(),
        failure(DecodeReason::ArrayLength { actual: 0, lower: 1, upper: Some(8) }, &["expected"])
    );
    let nine = value(&format!(r#"{{"kind":"ExpectedType","expected":[{}],"actual":"int"}}"#, ["\"map\""; 9].join(",")));
    assert_eq!(
        DecodeReason::from_value(&nine).unwrap_err(),
        failure(DecodeReason::ArrayLength { actual: 9, lower: 1, upper: Some(8) }, &["expected"])
    );
    let too_many = DecodeReason::ExpectedType { expected: vec![ValueKind::Map; 9], actual: ValueKind::Int };
    assert!(
        matches!(too_many.to_value(), Err(ToCborError::Canonical(CanonicalError::TypeMismatch { .. }))),
        "the encoder refuses it too"
    );
}

#[test]
fn a_family_is_read_by_its_kind_first_cheapest_first() {
    let kinds = ["A", "B"];
    assert_eq!(
        kind_of(&Value::int(1), &kinds).unwrap_err(),
        failure(DecodeReason::ExpectedType { expected: vec![ValueKind::Map], actual: ValueKind::Int }, &[])
    );
    assert_eq!(
        kind_of(&value(r#"{"other":1}"#), &kinds).unwrap_err(),
        failure(DecodeReason::MissingKey { key: Preview::of("kind") }, &[])
    );
    assert_eq!(
        kind_of(&value(r#"{"kind":1}"#), &kinds).unwrap_err(),
        failure(DecodeReason::ExpectedType { expected: vec![ValueKind::Text], actual: ValueKind::Int }, &["kind"])
    );
    assert_eq!(
        kind_of(&value(r#"{"kind":"C","extra":1}"#), &kinds).unwrap_err(),
        failure(DecodeReason::UnknownTextAlternative { actual: Preview::of("C") }, &["kind"]),
        "an unknown kind before the keys it would allow"
    );
    assert_eq!(kind_of(&value(r#"{"kind":"B","extra":1}"#), &kinds), Ok(1), "the kind alone");
    assert_eq!(
        CanonicalError::from_value(&value(r#"{"kind":"Nope","extra":1}"#)).unwrap_err(),
        failure(DecodeReason::UnknownTextAlternative { actual: Preview::of("Nope") }, &["kind"])
    );
    assert_eq!(
        CanonicalError::from_value(&value(r#"{"kind":"UnpairedSurrogate","extra":1}"#)).unwrap_err(),
        failure(DecodeReason::UnknownKeys { count: 1, first: Preview::of("extra") }, &[]),
        "then the keys the kind allows"
    );
    assert_eq!(
        CanonicalError::from_value(&value(r#"{"kind":"DuplicateKey"}"#)).unwrap_err(),
        failure(DecodeReason::MissingKey { key: Preview::of("key") }, &[])
    );
    assert_eq!(
        CanonicalError::from_value(&value(r#"{"kind":"RationalTooWide","limit":"x"}"#)).unwrap_err(),
        failure(DecodeReason::ExpectedType { expected: vec![ValueKind::Int], actual: ValueKind::Text }, &["limit"])
    );
}

#[test]
fn a_preview_decodes_only_as_of_could_have_built_it() {
    let a = |n: usize| "a".repeat(n);
    let decoded = |head: &str, length: u64| {
        let v = Value::map([(String::from("head"), Value::text(head)), (String::from("length"), Value::int(length))]);
        Previewed.decode(&v.unwrap())
    };
    let refused = |refusal| Err(failure(DecodeReason::InvalidPreview { refusal }, &[]));
    assert_eq!(decoded(&a(33), 33), refused(PreviewRefusal::HeadTooLong));
    assert_eq!(decoded(&a(33), 1), refused(PreviewRefusal::HeadTooLong), "the head first");
    assert_eq!(decoded("abc", 2), refused(PreviewRefusal::LengthBelowHead));
    assert_eq!(decoded("é", 1), refused(PreviewRefusal::LengthBelowHead), "its UTF-8 length");
    assert_eq!(decoded("abc", 4), refused(PreviewRefusal::HeadNotFull));
    assert_eq!(decoded(&a(31), 40), refused(PreviewRefusal::HeadNotFull));
    assert_eq!(decoded(&a(32), 40), Ok(Preview::of(&a(40))), "a truncated head");
    assert_eq!(decoded(&a(32), 32), Ok(Preview::of(&a(32))));
    assert_eq!(decoded(&a(31), 31), Ok(Preview::of(&a(31))));
    assert_eq!(decoded("", 0), Ok(Preview::of("")));
    let emoji = "\u{1F600}".repeat(32);
    assert_eq!(decoded(&emoji, 200), Ok(Preview::of(&"\u{1F600}".repeat(50))), "code points, not bytes");
}

#[test]
fn the_preview_codec_holds_its_normative_fields() {
    for text in ["", "abc", &"a".repeat(40), &"é".repeat(40), &"\u{1F600}".repeat(33), "\"\\\u{0}"] {
        let p = Preview::of(text);
        let v = Previewed.encode(&p).unwrap();
        let length = u64::try_from(text.len()).unwrap();
        assert_eq!(
            v,
            Value::map([(String::from("head"), Value::text(p.head())), (String::from("length"), Value::int(length))])
                .unwrap()
        );
        assert_eq!(Previewed.decode(&v), Ok(p), "{text:?}");
    }
    assert_eq!(
        Previewed.decode(&value(r#"{"head":"abc","length":4}"#)).unwrap_err(),
        failure(DecodeReason::InvalidPreview { refusal: PreviewRefusal::HeadNotFull }, &[])
    );
    let past = value(&format!(r#"{{"head":"abc","length":{}}}"#, MAX_DECODED_LENGTH + 1));
    assert_eq!(
        Previewed.decode(&past).unwrap_err(),
        failure(
            DecodeReason::IntegerRange {
                negative: false,
                bits: 54,
                lower: Some(IntegerBound::Exact { value: BigInt::from(0u8) }),
                upper: Some(IntegerBound::Exact { value: BigInt::from(MAX_DECODED_LENGTH) }),
            },
            &["length"]
        ),
        "every SDK holds a length up to 2^53 - 1"
    );
    assert_eq!(
        Previewed.decode(&value(r#"{"head":"abc"}"#)).unwrap_err(),
        failure(DecodeReason::MissingKey { key: Preview::of("length") }, &[])
    );
}

#[test]
fn an_unknown_enumeration_integer_is_named_by_its_type_and_bit_length() {
    let unknown = |negative: bool, bits: u64| {
        failure(
            DecodeReason::UnknownEnumInteger { enum_name: Preview::of("TrieChildren"), negative, actual_bits: bits },
            &[],
        )
    };
    assert_eq!(TrieChildren::from_value(&Value::int(3)), Ok(TrieChildren::Both), "the last case");
    assert_eq!(TrieChildren::from_value(&Value::int(4)).unwrap_err(), unknown(false, 3));
    assert_eq!(TrieChildren::from_value(&Value::int(7)).unwrap_err(), unknown(false, 3));
    assert_eq!(TrieChildren::from_value(&Value::int(0)).unwrap_err(), unknown(false, 0));
    assert_eq!(TrieChildren::from_value(&Value::int(-1)).unwrap_err(), unknown(true, 1));
    assert_eq!(TrieChildren::from_value(&Value::int(-4)).unwrap_err(), unknown(true, 3));
    let wide = Value::integer(BigInt::from(1u8) << 64u32).unwrap();
    assert_eq!(
        TrieChildren::from_value(&wide).unwrap_err(),
        unknown(false, 65),
        "past 64 bits, compared, never range-checked"
    );
    let wider = Value::integer(-(BigInt::from(1u8) << 200u32)).unwrap();
    assert_eq!(
        TrieChildren::from_value(&wider).unwrap_err(),
        unknown(true, 201),
        "the magnitude's bit length of -2^200"
    );
    assert_eq!(
        TrieChildren::from_value(&Value::text("both")).unwrap_err(),
        failure(DecodeReason::ExpectedType { expected: vec![ValueKind::Int], actual: ValueKind::Text }, &[])
    );
    let f = TrieChildren::from_value(&Value::int(1_000_000)).unwrap_err();
    assert_eq!(f, unknown(false, 20));
    assert_eq!(f.to_string(), "<root>: an integer of 20 bits is not a TrieChildren");
    assert_eq!(enum_case(&Value::int(-5), &[7, -5], "E"), Ok(1), "any wire, by its index");
}

#[test]
fn a_choice_selects_its_alternative_by_tag_with_the_selector_refusals() {
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Tag {
        A,
        B,
        Text,
    }
    let records: [(&[&str], &[&str], Tag); 2] = [(&["a"], &["a", "x"], Tag::A), (&["b"], &["b"], Tag::B)];
    let texts = [("t", Tag::Text)];
    assert_eq!(select(&value(r#"{"a":1,"x":2}"#), &records, &texts), Ok(Tag::A));
    assert_eq!(select(&value(r#"{"b":1}"#), &records, &texts), Ok(Tag::B));
    assert_eq!(select(&Value::text("t"), &records, &texts), Ok(Tag::Text));
    for v in [value(r#"{"a":1,"b":2}"#), Value::text("u"), Value::Null] {
        let tagged = select(&v, &records, &texts).unwrap_err();
        let indexed = select_alternative(&v, &[(&["a"], &["a", "x"]), (&["b"], &["b"])], &["t"]).unwrap_err();
        assert_eq!(tagged, indexed, "the same refusal as select_alternative for {v:?}");
    }
    assert_eq!(
        select(&value(r#"{"a":1,"b":2}"#), &records, &texts).unwrap_err(),
        failure(DecodeReason::NoMapAlternative { keys: 2 }, &[])
    );
    assert_eq!(
        select(&Value::Null, &records, &texts).unwrap_err(),
        failure(
            DecodeReason::ExpectedType { expected: vec![ValueKind::Map, ValueKind::Text], actual: ValueKind::Null },
            &[]
        )
    );
}

#[test]
fn a_choice_expects_the_kinds_of_the_alternatives_it_has() {
    let expected =
        |kinds: &[ValueKind], actual| failure(DecodeReason::ExpectedType { expected: kinds.to_vec(), actual }, &[]);
    // text alternatives alone: a kind enum, named texts, a choice of texts
    assert_eq!(CanonicalErrorKind::from_value(&Value::Bool(true)), Err(expected(&[ValueKind::Text], ValueKind::Bool)));
    assert_eq!(
        CanonicalErrorKind::from_value(&value(r#"{"a":1}"#)),
        Err(expected(&[ValueKind::Text], ValueKind::Map)),
        "a map, with no record to fit"
    );
    assert_eq!(ProfilePattern::from_value(&Value::int(1)), Err(expected(&[ValueKind::Text], ValueKind::Int)));
    assert_eq!(
        PreviewRefusal::from_value(&Value::text("nope")),
        Err(failure(DecodeReason::UnknownTextAlternative { actual: Preview::of("nope") }, &[]))
    );
    // record alternatives alone
    assert_eq!(
        RefusalMode::from_value(&Value::text("fixed")),
        Err(expected(&[ValueKind::Map], ValueKind::Text)),
        "a text, with no text to be"
    );
    assert_eq!(
        RefusalMode::from_value(&value(r#"{"other":1}"#)),
        Err(failure(DecodeReason::NoMapAlternative { keys: 1 }, &[]))
    );
    // both
    assert_eq!(
        RefusalOutcome::from_value(&Value::int(1)),
        Err(expected(&[ValueKind::Map, ValueKind::Text], ValueKind::Int))
    );
    // a family's text-choice field, under its key
    assert_eq!(
        DecodeReason::from_value(&value(r#"{"kind":"InvalidPreview","refusal":true}"#)),
        Err(failure(
            DecodeReason::ExpectedType { expected: vec![ValueKind::Text], actual: ValueKind::Bool },
            &["refusal"]
        ))
    );
    // the selectors alike
    let records: [(&[&str], &[&str]); 1] = [(&["a"], &["a"])];
    assert_eq!(select_alternative(&Value::text("a"), &records, &[]), Err(expected(&[ValueKind::Map], ValueKind::Text)));
    assert_eq!(
        select_alternative(&value(r#"{"a":1}"#), &[], &["a"]),
        Err(expected(&[ValueKind::Text], ValueKind::Map))
    );
    assert_eq!(select(&value(r#"{"a":1}"#), &[], &[("a", 0u8)]), Err(expected(&[ValueKind::Text], ValueKind::Map)));
    assert_eq!(
        select(&Value::text("a"), &[(&["a"][..], &["a"][..], 0u8)], &[]),
        Err(expected(&[ValueKind::Map], ValueKind::Text))
    );
}

#[test]
fn a_choice_or_family_of_no_alternatives_is_the_codecs_misuse() {
    // the same tags in every SDK: a choice of no alternatives names no names, a family or enumeration has no cases
    let names = failure(DecodeReason::Misuse { misuse: CodecMisuse::SchemaNames }, &[]);
    let cases = failure(DecodeReason::Misuse { misuse: CodecMisuse::SchemaCases }, &[]);
    for v in [Value::Null, Value::Bool(true), Value::text("a"), Value::int(1), value(r#"{"kind":"A"}"#)] {
        assert_eq!(select_alternative(&v, &[], &[]), Err(names.clone()), "before {v:?} is read");
        assert_eq!(select::<u8>(&v, &[], &[]), Err(names.clone()), "before {v:?} is read");
        assert_eq!(kind_of(&v, &[]), Err(cases.clone()), "before {v:?} is read");
        assert_eq!(enum_case(&v, &[], "Empty"), Err(cases.clone()), "before {v:?} is read");
    }
}

#[test]
fn a_wide_bound_is_wider_than_any_exact_one() {
    let wide = |bits: u64| value(&format!(r#"{{"kind":"Wide","negative":false,"bits":{bits}}}"#));
    assert_eq!(IntegerBound::from_value(&wide(129)), Ok(IntegerBound::Wide { negative: false, bits: 129 }));
    assert_eq!(
        IntegerBound::from_value(&wide(128)),
        Err(failure(
            DecodeReason::IntegerRange {
                negative: false,
                bits: 8,
                lower: Some(IntegerBound::Exact { value: BigInt::from(129u8) }),
                upper: Some(IntegerBound::Exact { value: BigInt::from(P - 1) }),
            },
            &["bits"]
        )),
        "an end of 128 bits is held exactly, and a bit length is a size at most 2^53 - 1"
    );
    assert!(
        matches!(
            IntegerBound::Wide { negative: true, bits: 128 }.to_value(),
            Err(ToCborError::Canonical(CanonicalError::TypeMismatch { .. }))
        ),
        "nor is one encoded"
    );
}

#[test]
fn a_long_head_is_refused_before_it_is_copied_and_a_preview_length_is_a_u64() {
    let long = value(&format!(r#"{{"head":"{}","length":1}}"#, "h".repeat(1 << 20)));
    assert_eq!(
        Previewed.decode(&long).unwrap_err(),
        failure(DecodeReason::InvalidPreview { refusal: PreviewRefusal::HeadTooLong }, &[])
    );
    assert_eq!(
        Previewed.decode(&value(r#"{"head":1,"length":1}"#)).unwrap_err(),
        failure(DecodeReason::ExpectedType { expected: vec![ValueKind::Text], actual: ValueKind::Int }, &["head"])
    );
    assert_eq!(
        Previewed.decode(&value(r#"{"head":"a","length":1,"x":0}"#)).unwrap_err(),
        failure(DecodeReason::UnknownKeys { count: 1, first: Preview::of("x") }, &[])
    );
    let at_most = format!(r#"{{"head":"{}","length":{MAX_DECODED_LENGTH}}}"#, "a".repeat(32));
    let p = Previewed.decode(&value(&at_most)).unwrap();
    assert_eq!((p.head(), p.length(), p.is_truncated()), ("a".repeat(32).as_str(), MAX_DECODED_LENGTH, true));
    assert_eq!(Previewed.encode(&p), Ok(value(&at_most)), "the largest length round trips");
}

#[test]
fn a_decode_failure_renders_its_typed_reason() {
    let cases = [
        (
            DecodeReason::ExpectedType { expected: vec![ValueKind::Map], actual: ValueKind::Text },
            "expected map, got text",
        ),
        (
            DecodeReason::ExpectedType { expected: vec![ValueKind::Map, ValueKind::Text], actual: ValueKind::Null },
            "expected map or text, got null",
        ),
        (DecodeReason::ByteLength { actual: 3, lower: 32, upper: Some(32) }, "byte string of 3 bytes, expected 32"),
        (DecodeReason::ByteLength { actual: 3, lower: 4, upper: None }, "byte string of 3 bytes, expected 4.."),
        (DecodeReason::TextLength { actual: 9, lower: 0, upper: Some(8) }, "text of 9 UTF-8 bytes, expected 0..8"),
        (DecodeReason::ArrayLength { actual: 0, lower: 1, upper: Some(8) }, "array of 0 elements, expected 1..8"),
        (DecodeReason::MissingKey { key: Preview::of("x") }, "missing required key \"x\""),
        (
            DecodeReason::UnknownKeys { count: 1, first: Preview::of("a") },
            "1 unknown key, the first \"a\" (UTF-8 length 1)",
        ),
        (DecodeReason::OverWeight { limit: 7 }, "the value weighs over 7"),
        (DecodeReason::InvalidPreview { refusal: PreviewRefusal::HeadNotFull }, "not a preview: headNotFull"),
        (DecodeReason::NoMapAlternative { keys: 2 }, "no alternative fits a map of 2 keys"),
    ];
    for (reason, text) in cases {
        assert_eq!(DecodeFailure::new(reason).at_key("k").to_string(), format!("k: {text}"));
    }
}

#[test]
fn a_sized_pattern_checks_its_size_before_its_pattern() {
    use dilf4s_core::codec::{SizedMatching, TextPattern};
    let codec = SizedMatching { pattern: TextPattern::Hex, lo: 0, hi: Some(4) };
    assert_eq!(
        codec.decode(&Value::text("zzzzzz")).unwrap_err(),
        failure(DecodeReason::TextLength { actual: 6, lower: 0, upper: Some(4) }, &[]),
        "a long text that does not match is refused by its length"
    );
    assert_eq!(
        codec.decode(&Value::text("abc")).unwrap_err(),
        failure(DecodeReason::PatternMismatch { pattern: ProfilePattern::Hex, actual: Preview::of("abc") }, &[]),
        "a text within the size that does not match is refused by the pattern"
    );
    assert_eq!(codec.decode(&Value::text("abcd")).unwrap(), "abcd");
    assert_eq!(codec.encode(&String::from("abcd")).unwrap(), Value::text("abcd"));
    assert!(matches!(
        codec.encode(&String::from("zzzzzz")),
        Err(ToCborError::Canonical(CanonicalError::TypeMismatch { .. }))
    ));
    assert!(matches!(
        codec.encode(&String::from("abc")),
        Err(ToCborError::Canonical(CanonicalError::TypeMismatch { .. }))
    ));
}

/// `x` reads back from its canonical value, its CBOR and its JSON, exactly.
fn holds<T: Model + PartialEq + core::fmt::Debug>(x: &T) -> &'static str {
    let v = x.to_value().unwrap();
    assert_eq!(&T::from_value(&v).unwrap(), x, "{x:?} decodes back");
    assert_eq!(&T::from_cbor(&x.to_cbor().unwrap()).unwrap(), x, "{x:?} through CBOR");
    assert_eq!(&T::from_json(&json::render_within(&v, 1 << 16).unwrap()).unwrap(), x, "{x:?} through JSON");
    core::any::type_name::<T>()
}

/// 2^53, one past `Number.MAX_SAFE_INTEGER`: a TypeScript number holds it, but as it holds 2^53 + 1.
const P: u64 = 1 << 53;

/// The encoding ceiling, which bounds a size bound and a byte limit (`limits.canonical-max-encoded-bytes`).
const CEILING: u32 = 2_147_483_639;

#[test]
fn the_integer_rule_a_size_bound_and_a_byte_limit_hold_their_ceiling_and_refuse_one_past_it() {
    use dilf4s_core::error::{EncodeError, RenderError, SchemaReason};
    const RENDER: u32 = 536_870_888;
    let exact = |n: u64| Some(IntegerBound::Exact { value: BigInt::from(n) });
    assert_eq!(usize::try_from(CEILING).unwrap(), dilf4s_core::cbor::MAX_ENCODED_BYTES);
    assert_eq!(usize::try_from(RENDER).unwrap(), json::MAX_RENDER_BYTES);
    holds(&EncodeError::TooLarge { limit: CEILING });
    holds(&RenderError::TooLarge { limit: RENDER });
    holds(&SchemaReason::TextLength { actual: 0, lower: CEILING, upper: Some(CEILING) });
    let range = |bits: u64, upper: u32| DecodeReason::IntegerRange {
        negative: false,
        bits,
        lower: exact(0),
        upper: exact(u64::from(upper)),
    };
    let too_large = |limit: u64| format!(r#"{{"kind":"TooLarge","limit":{limit}}}"#);
    assert_eq!(
        EncodeError::from_value(&value(&too_large(u64::from(CEILING) + 1))).unwrap_err(),
        failure(range(31, CEILING), &["limit"]),
        "one past the encoding ceiling"
    );
    assert_eq!(
        RenderError::from_value(&value(&too_large(u64::from(RENDER) + 1))).unwrap_err(),
        failure(range(29, RENDER), &["limit"]),
        "one past the rendering ceiling"
    );
    assert_eq!(
        DecodeReason::from_value(&value(&format!(
            r#"{{"kind":"ByteLength","actual":0,"lower":{}}}"#,
            u64::from(CEILING) + 1
        )))
        .unwrap_err(),
        failure(range(31, CEILING), &["lower"]),
        "a lower bound one past the ceiling"
    );
    assert_eq!(
        EncodeError::TooLarge { limit: CEILING + 1 }.to_cbor().unwrap_err(),
        dilf4s_core::codec::ToCborError::Canonical(CanonicalError::TypeMismatch {
            reason: SchemaReason::IntegerRange {
                negative: false,
                bits: 31,
                lower: exact(0),
                upper: exact(u64::from(CEILING))
            }
        }),
        "and refuses it when encoded"
    );
}

#[test]
fn the_integer_rule_a_64_bit_field_holds_2_to_the_53_in_each_family_that_has_one() {
    use dilf4s_core::error::{BuildError, SchemaReason};
    use dilf4s_core::generated::{bloom_errors as b, crypto_errors as c, jlvm_errors as j, proofs_errors as p};
    use dilf4s_core::generated::{hash_errors as h, store_errors as s};
    let signed = i64::try_from(P).unwrap();
    let families = [
        holds(&BuildError::TooManyCopies { copies: P, limit: P }),
        holds(&CanonicalError::UnexpectedEnd { offset: P }),
        holds(&DecodeReason::ByteLength { actual: P, lower: 0, upper: Some(CEILING) }),
        holds(&SchemaReason::ArrayLength { actual: P, lower: 0, upper: Some(CEILING) }),
        holds(&h::HashError::InvalidLength { algorithm: h::HashAlgorithm::Sha256, expected: 32, actual: P }),
        holds(&b::BloomError::ByteLength { expected: 16, actual: P }),
        holds(&c::CryptoEncodingReason::Width { expected: P, actual: P + 1 }),
        holds(&c::CryptoKeyReason::Eip2333SeedLength { actual: P }),
        holds(&c::DerivationReason::SeedLength { actual: P }),
        holds(&c::EcrecoverError::DigestLength { actual: P }),
        holds(&c::EcrecoverKeyFault::Length { actual: P }),
        holds(&c::Groth16MalformedReason::Width {
            subject: c::Groth16Subject::Proof,
            index: None,
            expected: P,
            actual: P,
        }),
        holds(&c::GroupDecodeReason::Width { expected: 33, actual: P }),
        holds(&c::KesError::PeriodOutOfRange { period: signed, first: 0, total: 64 }),
        holds(&c::KesMalformedReason::Width { subject: c::KesSubject::Signature, expected: P, actual: P }),
        holds(&c::KeyError::InvalidEntropy { actual: Some(P) }),
        holds(&c::SigmaError::ProofLength { expected: 56, actual: P }),
        holds(&c::SigmaPropositionReason::Threshold { k: signed, children: 2 }),
        holds(&c::SigmaProverError::InvalidChallengeLength { expected: 24, actual: P }),
        holds(&c::VrfError::Malformed { subject: c::VrfSubject::Proof, expected: 80, actual: P }),
        holds(&c::ZkMalformedReason::PairingInputWidth { actual: P }),
        holds(&c::ZkPointReason::Backend { operation: c::ZkOperation::Pairing, status: -1, input_width: P }),
        holds(&p::MerkleError::IndexOutOfRange { index: i128::from(P), size: i128::from(P) }),
        holds(&p::PoseidonMerkleError::DepthMismatch { expected: 4, actual: P }),
        holds(&p::TrieEncodingReason::SegmentLength { bits: P, bytes: P }),
        holds(&p::TrieKeyReason::FixedLength { bytes: 2, actual: P }),
        holds(&p::VersionRefusal::EncodedWidth { expected: 8, actual: P }),
        holds(&s::StoreConfigReason::BlockCacheBytes { actual: signed, minimum: signed }),
        holds(&s::StoreCorruptionReason::MissingPerfectNode { level: 1, index: P }),
        holds(&s::StoreEncodingReason::FixedWidth { expected: P, actual: P }),
        holds(&s::StoreError::NotFound { key_bytes: P, prefix: Preview::of("00") }),
        holds(&j::JlvmCryptoReason::ByteWidth { role: j::JlvmRole::Argument, expected: 32, actual: P }),
    ];
    assert_eq!(families.len(), 32, "the families with a 64-bit field");
}

#[test]
fn the_integer_rule_a_64_bit_field_refuses_2_to_the_63_and_a_bounded_size_2_to_the_53() {
    use dilf4s_core::error::SchemaReason;
    use dilf4s_core::generated::hash_errors::{HashAlgorithm, HashError};
    let exact = |n: u64| Some(IntegerBound::Exact { value: BigInt::from(n) });
    holds(&CanonicalError::UnexpectedEnd { offset: i64::MAX.unsigned_abs() });
    assert_eq!(
        CanonicalError::from_value(&value(r#"{"kind":"UnexpectedEnd","offset":9223372036854775808}"#)).unwrap_err(),
        failure(
            DecodeReason::IntegerRange {
                negative: false,
                bits: 64,
                lower: exact(0),
                upper: exact(i64::MAX.unsigned_abs())
            },
            &["offset"]
        ),
        "2^63 is past a 64-bit field"
    );
    assert_eq!(
        CanonicalError::UnexpectedEnd { offset: 1 << 63 }.to_value().unwrap_err(),
        ToCborError::Canonical(CanonicalError::TypeMismatch {
            reason: SchemaReason::IntegerRange {
                negative: false,
                bits: 64,
                lower: exact(0),
                upper: exact(i64::MAX.unsigned_abs())
            }
        }),
        "and refused when encoded, never wrapped"
    );
    holds(&HashError::InvalidLength { algorithm: HashAlgorithm::Sha256, expected: P - 1, actual: 1 });
    assert_eq!(
        HashError::from_value(&value(
            r#"{"kind":"InvalidLength","algorithm":"SHA-256","expected":9007199254740992,"actual":1}"#
        ))
        .unwrap_err(),
        failure(
            DecodeReason::IntegerRange { negative: false, bits: 54, lower: exact(0), upper: exact(P - 1) },
            &["expected"]
        ),
        "a size bounded by the rule holds 2^53 - 1 and refuses 2^53"
    );
    assert_eq!(
        HashError::InvalidLength { algorithm: HashAlgorithm::Sha256, expected: P, actual: 1 }.to_value().unwrap_err(),
        ToCborError::Canonical(CanonicalError::TypeMismatch {
            reason: SchemaReason::IntegerRange { negative: false, bits: 54, lower: exact(0), upper: exact(P - 1) }
        }),
        "and refuses it when encoded, typed"
    );
    // an array decoded is held in memory, so its length is bounded; one encoded may hold no memory, so is 64-bit
    assert_eq!(
        DecodeReason::from_value(&value(r#"{"kind":"ArrayLength","actual":9007199254740992,"lower":0}"#)).unwrap_err(),
        failure(
            DecodeReason::IntegerRange { negative: false, bits: 54, lower: exact(0), upper: exact(P - 1) },
            &["actual"]
        ),
        "a decoded array's length refuses 2^53"
    );
    assert_eq!(
        DecodeReason::ArrayLength { actual: P, lower: 0, upper: None }.to_value().unwrap_err(),
        ToCborError::Canonical(CanonicalError::TypeMismatch {
            reason: SchemaReason::IntegerRange { negative: false, bits: 54, lower: exact(0), upper: exact(P - 1) }
        }),
        "and refuses it when encoded"
    );
}

/// A zero-sized element whose codec refuses every value: an array's refusal that comes before its elements are
/// encoded is told apart from theirs.
struct Unencodable;

impl Unencodable {
    const REFUSAL: ToCborError = ToCborError::Canonical(CanonicalError::DepthExceeded { limit: 0 });
}

impl Codec for Unencodable {
    type Target = ();
    fn encode_at(&self, (): &(), _: Encoding<'_>) -> Result<Value, ToCborError> {
        Err(Self::REFUSAL)
    }
    fn decode(&self, _: &Value) -> Result<(), DecodeFailure> {
        Ok(())
    }
}

#[test]
#[cfg(target_pointer_width = "64")]
fn an_array_of_a_zero_sized_type_is_reported_at_any_length_and_a_bound_past_2_to_the_63_is_the_codecs_misuse() {
    use dilf4s_core::codec::{DEFAULT_ENCODING_WEIGHT, LiteralText, MAX_VALUES, VecOf};
    use dilf4s_core::error::{HostType, SchemaReason};
    let bounded = VecOf { element: LiteralText("x"), min: 0, max: Some(1) };
    // a zero-sized element takes no memory, so an array of 2^53 of them is built in O(1)
    let refused = match bounded.encode(&vec![(); 1 << 53]).unwrap_err() {
        ToCborError::Canonical(e) => e,
        other @ ToCborError::TooLarge(_) => panic!("its length is refused before the budget: {other}"),
    };
    assert_eq!(
        refused,
        CanonicalError::TypeMismatch { reason: SchemaReason::ArrayLength { actual: P, lower: 0, upper: Some(1) } },
        "its length, 2^53"
    );
    holds(&refused);
    let past = vec![(); usize::MAX];
    let int64 = ToCborError::Canonical(CanonicalError::TypeMismatch {
        reason: SchemaReason::ValueType { expected: HostType::Int64 },
    });
    let unbounded = VecOf { element: Unencodable, min: 0, max: None };
    // a length past 2^63 - 1 is no 64-bit size: refused before it is reported or an element is encoded
    assert_eq!(bounded.encode(&past).unwrap_err(), int64, "bounded");
    assert_eq!(unbounded.encode(&past).unwrap_err(), int64, "unbounded");
    // past the budget (each element weighs at least 1, and the array 1 more): TooLarge with the budget as its limit,
    // before any element is encoded (the element's own refusal would otherwise come first)
    let budget = usize::try_from(DEFAULT_ENCODING_WEIGHT).unwrap();
    let too_large = ToCborError::TooLarge(dilf4s_core::cbor::TooLarge { limit: budget });
    assert_eq!(unbounded.encode(&vec![(); budget]).unwrap_err(), too_large, "as long as the budget");
    assert_eq!(unbounded.encode(&vec![(); budget - 1]).unwrap_err(), Unencodable::REFUSAL, "within the budget");
    assert_eq!(
        unbounded.encode_within(&vec![(); 2], 2).unwrap_err(),
        ToCborError::TooLarge(dilf4s_core::cbor::TooLarge { limit: 2 }),
        "a caller's budget"
    );
    // a budget past the ceiling is applied as the ceiling: an array longer than the ceiling is past it by weight, and
    // one the ceiling holds by weight but no encoding within it does (each element is at least a byte, after its
    // head) is refused by the ceiling, both before any element is encoded
    let ceiling = dilf4s_core::cbor::MAX_ENCODED_BYTES;
    let past_ceiling = ToCborError::TooLarge(dilf4s_core::cbor::TooLarge { limit: ceiling });
    assert_eq!(MAX_VALUES, isize::MAX.unsigned_abs() / size_of::<Value>(), "the layout's limit");
    assert!(MAX_VALUES > ceiling, "on a 64-bit platform, the ceiling is the lower");
    let all = u64::MAX;
    // an array of 2^16 or more elements has a 5-byte head, so ceiling - 5 elements of a byte each are the most an
    // encoding within the ceiling holds; ceiling - 1 are the most its weight (one more) holds
    assert_eq!(
        unbounded.encode_within(&vec![(); ceiling - 4], all).unwrap_err(),
        past_ceiling,
        "one more than the ceiling holds"
    );
    assert_eq!(
        unbounded.encode_within(&vec![(); ceiling - 1], all).unwrap_err(),
        past_ceiling,
        "the most the ceiling holds by weight"
    );
    assert_eq!(unbounded.encode_within(&vec![(); ceiling], all).unwrap_err(), past_ceiling, "past it by weight");
    assert_eq!(unbounded.encode_within(&vec![(); ceiling + 1], all).unwrap_err(), past_ceiling, "one past the ceiling");
    assert_eq!(
        unbounded.encode_within(&vec![(); MAX_VALUES + 1], all).unwrap_err(),
        past_ceiling,
        "one past the layout's limit"
    );
    assert_eq!(
        unbounded.encode_within(&vec![(); usize::try_from(i64::MAX).unwrap()], all).unwrap_err(),
        past_ceiling,
        "2^63 - 1"
    );
    assert_eq!(unbounded.encode(&vec![(); 2]).unwrap_err(), Unencodable::REFUSAL, "a length it holds encodes each");
    // within the ceiling, the values grow as they are built: the first element's refusal comes before any allocation
    // the whole array would need
    assert_eq!(
        unbounded.encode_within(&vec![(); ceiling - 5], all).unwrap_err(),
        Unencodable::REFUSAL,
        "the most it holds"
    );
}

#[test]
fn a_size_bound_past_the_ceiling_or_below_its_lower_bound_is_the_codecs_misuse_before_any_value() {
    use alloc::collections::BTreeMap;
    use dilf4s_core::codec::{
        Boxed, Fields, FixedBytes, LiteralText, SizedBytes, SizedMatching, SizedText, TextMapOf, TextPattern, VecOf,
        optional_field,
    };
    use dilf4s_core::error::SchemaReason;
    let ceiling = dilf4s_core::cbor::MAX_ENCODED_BYTES;
    assert_eq!(ceiling, 2_147_483_639, "2^31 - 9, in every SDK");
    let encoding = ToCborError::Canonical(CanonicalError::TypeMismatch {
        reason: SchemaReason::Misuse { misuse: CodecMisuse::SchemaSizeBounds },
    });
    let decoding = failure(DecodeReason::Misuse { misuse: CodecMisuse::SchemaSizeBounds }, &[]);
    // past the ceiling, below the lower bound, or both; Rust's usize rules out a negative bound
    for (lo, hi) in
        [(ceiling + 1, None), (0, Some(ceiling + 1)), (2, Some(1)), (ceiling + 1, Some(ceiling)), (usize::MAX, None)]
    {
        let at = format!("{lo}..{hi:?}");
        assert_eq!(SizedBytes { lo, hi }.encode(&Vec::new()).unwrap_err(), encoding, "bytes {at}");
        assert_eq!(SizedBytes { lo, hi }.decode(&Value::Null).unwrap_err(), decoding, "bytes {at}, before the value");
        assert_eq!(SizedText { lo, hi }.encode(&String::new()).unwrap_err(), encoding, "text {at}");
        assert_eq!(SizedText { lo, hi }.decode(&Value::Null).unwrap_err(), decoding, "text {at}, before the value");
        let matching = SizedMatching { pattern: TextPattern::Hex, lo, hi };
        assert_eq!(matching.encode(&String::new()).unwrap_err(), encoding, "matching {at}");
        assert_eq!(matching.decode(&Value::Null).unwrap_err(), decoding, "matching {at}, before the value");
        let vec = VecOf { element: LiteralText("x"), min: lo, max: hi };
        assert_eq!(vec.encode(&Vec::new()).unwrap_err(), encoding, "array {at}");
        assert_eq!(vec.decode(&Value::Null).unwrap_err(), decoding, "array {at}, before the value");
        // refused before the weight or any value is read, and by every codec built from it, so that no empty array or
        // map hides it
        let bytes = SizedBytes { lo, hi };
        assert_eq!(bytes.decode_within(&Value::Null, 0).unwrap_err(), decoding, "bytes {at}, before the weight");
        let empty = Value::array(vec![]).unwrap();
        let of_bytes = VecOf { element: bytes, min: 0, max: None };
        assert_eq!(of_bytes.encode(&Vec::new()).unwrap_err(), encoding, "an empty array of bytes {at}");
        assert_eq!(of_bytes.decode(&empty).unwrap_err(), decoding, "an empty array of bytes {at}");
        let map = TextMapOf(Boxed(bytes));
        assert_eq!(map.encode(&BTreeMap::new()).unwrap_err(), encoding, "an empty map of bytes {at}");
        assert_eq!(map.decode_within(&Value::Null, 0).unwrap_err(), decoding, "a map of bytes {at}, before the weight");
    }
    // nor does an absent field: a record's field refuses its codec's misuse, at its key, before it is looked up
    let misused_bytes = SizedBytes { lo: 2, hi: Some(1) };
    assert_eq!(
        Encoding::root(1, |at| optional_field("a", &misused_bytes, None, at)).unwrap_err(),
        encoding,
        "an absent field"
    );
    // and before a budget: within one of 0
    assert_eq!(misused_bytes.encode_within(&Vec::new(), 0).unwrap_err(), encoding, "before the budget");
    let empty_map = Value::map(Vec::new()).unwrap();
    let fields = Fields::of(&empty_map, &["a"]).unwrap();
    let at_a = failure(DecodeReason::Misuse { misuse: CodecMisuse::SchemaSizeBounds }, &["a"]);
    assert_eq!(fields.optional("a", &misused_bytes).unwrap_err(), at_a, "an absent optional field");
    assert_eq!(fields.required("a", &misused_bytes).unwrap_err(), at_a, "an absent required field, before MissingKey");
    // a fixed size past the ceiling is the same misuse, which its encoder and decoder refuse before the value: never a
    // build failure (its array, past 2 GiB, is not held here)
    let past = FixedBytes::<{ dilf4s_core::cbor::MAX_ENCODED_BYTES + 1 }>;
    assert_eq!(past.misuse(), Some(CodecMisuse::SchemaSizeBounds), "a fixed size past the ceiling");
    assert_eq!(FixedBytes::<{ dilf4s_core::cbor::MAX_ENCODED_BYTES }>.misuse(), None, "the ceiling is a fixed size");
    assert_eq!(FixedBytes::<0>.misuse(), None, "0 is a fixed size");
    // 0 and the ceiling are bounds, reported exactly
    let bound = u32::try_from(ceiling).unwrap();
    assert_eq!(SizedBytes { lo: 0, hi: Some(0) }.decode(&Value::bytes([].as_slice())), Ok(Vec::new()), "0..0");
    assert_eq!(
        SizedBytes { lo: ceiling, hi: Some(ceiling) }.decode(&Value::bytes([].as_slice())).unwrap_err(),
        failure(DecodeReason::ByteLength { actual: 0, lower: bound, upper: Some(bound) }, &[]),
        "the ceiling is a bound"
    );
    assert_eq!(
        SizedText { lo: ceiling, hi: None }.encode(&String::new()).unwrap_err(),
        ToCborError::Canonical(CanonicalError::TypeMismatch {
            reason: SchemaReason::TextLength { actual: 0, lower: bound, upper: None }
        }),
        "the ceiling is a lower bound with no upper"
    );
    assert_eq!(
        VecOf { element: LiteralText("x"), min: 1, max: Some(ceiling) }
            .decode(&Value::array(vec![]).unwrap())
            .unwrap_err(),
        failure(DecodeReason::ArrayLength { actual: 0, lower: 1, upper: Some(bound) }, &[]),
        "the ceiling is an upper bound"
    );
}

#[test]
fn an_array_past_its_reservation_grows_to_its_length_and_refuses_a_late_element_as_alone() {
    use dilf4s_core::codec::{U64In, UINT, VecOf};
    use dilf4s_core::error::SchemaReason;
    // past the 1024 values reserved up front, the values grow as the elements are built, up to the array's length
    let values: Vec<u64> = (0..5000).collect();
    let every = VecOf { element: UINT, min: 0, max: None };
    let encoded = every.encode(&values).unwrap();
    assert_eq!(every.decode(&encoded).unwrap(), values, "every element, in order, through several growths");
    let mut late = vec![0_u64; 3000];
    late[2999] = 11;
    let small = VecOf { element: U64In { lo: 0, hi: 10 }, min: 0, max: None };
    let exact = |n: u64| Some(IntegerBound::Exact { value: BigInt::from(n) });
    assert_eq!(
        small.encode(&late).unwrap_err(),
        ToCborError::Canonical(CanonicalError::TypeMismatch {
            reason: SchemaReason::IntegerRange { negative: false, bits: 4, lower: exact(0), upper: exact(10) }
        }),
        "the last element's own refusal, past two growths"
    );
}
