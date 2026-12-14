//! The typed encoders' weight budget (docs/specs/canonical-encoding.md section 2): every node a model's value keeps is
//! charged as it is built, so a value heavier than the budget is refused as `TooLarge`, its limit the budget as applied,
//! before more than the budget is built. The default is the proof weight, 2^24; a caller gives its own. Every refusal
//! is compared whole.

#![allow(clippy::unwrap_used, clippy::panic, clippy::arithmetic_side_effects, reason = "tests fail by panicking")]

extern crate alloc;

use alloc::collections::BTreeMap;
use core::cell::Cell;

use dilf4s_core::cbor::{self, MAX_ENCODED_BYTES, TooLarge};
use dilf4s_core::codec::{
    Any, BigIntIn, Bytes, Codec, DEFAULT_ENCODING_WEIGHT, Encoding, LiteralText, Matching, Model, SizedBytes,
    SizedMatching, SizedText, Text, TextMapOf, TextPattern, ToCborError, U64In, VecOf,
};
use dilf4s_core::error::{DecodeFailure, IntegerBound, SchemaReason};
use dilf4s_core::generated::limits::MAX_PROOF_WEIGHT;
use dilf4s_core::generated::merkle::MerkleInclusion;
use dilf4s_core::value::{MAX_INTEGER_BITS, MAX_WEIGHT};
use dilf4s_core::{BigInt, CanonicalError, Value};

fn too_large(limit: u64) -> ToCborError {
    ToCborError::TooLarge(TooLarge { limit: usize::try_from(limit).unwrap() })
}

fn mismatch(reason: SchemaReason) -> ToCborError {
    ToCborError::Canonical(CanonicalError::TypeMismatch { reason })
}

#[test]
fn the_default_budget_is_the_proof_weight_and_a_value_at_it_encodes() {
    assert_eq!(DEFAULT_ENCODING_WEIGHT, MAX_PROOF_WEIGHT, "2^24");
    assert_eq!(DEFAULT_ENCODING_WEIGHT, 1 << 24);
    // a byte string weighs its length and one
    let at = vec![0_u8; usize::try_from(DEFAULT_ENCODING_WEIGHT - 1).unwrap()];
    assert_eq!(Bytes.encode(&at).unwrap().weight(), DEFAULT_ENCODING_WEIGHT, "at the budget");
    let past = vec![0_u8; usize::try_from(DEFAULT_ENCODING_WEIGHT).unwrap()];
    assert_eq!(Bytes.encode(&past), Err(too_large(DEFAULT_ENCODING_WEIGHT)), "one past it");
    assert_eq!(Bytes.encode_within(&past, DEFAULT_ENCODING_WEIGHT + 1).unwrap().weight(), DEFAULT_ENCODING_WEIGHT + 1);
    // the default given as a budget is the default; a budget of 0 is 0, which no value fits, never the default
    assert_eq!(Bytes.encode_within(&at, DEFAULT_ENCODING_WEIGHT).unwrap().weight(), DEFAULT_ENCODING_WEIGHT);
    assert_eq!(Bytes.encode_within(&Vec::new(), 0), Err(too_large(0)), "an empty byte string within 0");
}

#[test]
fn a_callers_budget_is_charged_the_values_weight_exactly() {
    let model = MerkleInclusion { index: 3, size: 9, path: vec![vec![7; 32]; 4] };
    let value = model.to_value().unwrap();
    let w = value.weight();
    assert_eq!(model.to_value_within(w), Ok(value.clone()), "within its weight");
    assert_eq!(model.to_value_within(w - 1), Err(too_large(w - 1)), "within one less");
    assert_eq!(model.to_value_within(0), Err(too_large(0)), "within 0");
    // the encoding is at least as long as the weight, so its length is a budget it fits
    let bytes = model.to_cbor().unwrap();
    let n = bytes.len();
    assert!(u64::try_from(n).unwrap() >= w, "no encoding is shorter than its weight");
    assert_eq!(model.to_cbor_within(n), Ok(bytes), "within its length");
    assert_eq!(model.to_cbor_within(n - 1), Err(ToCborError::TooLarge(TooLarge { limit: n - 1 })), "one short");
    assert_eq!(model.to_cbor_within(0), Err(ToCborError::TooLarge(TooLarge { limit: 0 })), "a limit of 0");
}

#[test]
fn a_budget_past_the_ceiling_is_applied_as_the_ceiling() {
    // a zero-sized element takes no memory: an array longer than the budget is refused from its length, before any
    // element is built, the limit the budget as applied
    let unbounded = VecOf { element: LiteralText("x"), min: 0, max: None };
    let ceiling = u64::try_from(MAX_ENCODED_BYTES).unwrap();
    let past = vec![(); MAX_ENCODED_BYTES + 10];
    assert_eq!(unbounded.encode_within(&past, ceiling + 10), Err(too_large(ceiling)), "the ceiling");
    assert_eq!(unbounded.encode(&past), Err(too_large(DEFAULT_ENCODING_WEIGHT)), "the default");
    assert_eq!(cbor::MAX_ENCODED_BYTES, 2_147_483_639);
}

#[test]
fn a_value_heavier_than_the_ceiling_is_refused_under_any_budget() {
    // a value sharing its parts: 64 levels of pairs over one byte string weigh past 2^63 - 1, saturating there
    let mut shared = Value::bytes(vec![0_u8]);
    for _ in 0..64 {
        shared = Value::array(vec![shared.clone(), shared]).unwrap();
    }
    assert_eq!(shared.weight(), MAX_WEIGHT, "saturated");
    let ceiling = u64::try_from(MAX_ENCODED_BYTES).unwrap();
    assert_eq!(Any.encode_within(&shared, u64::MAX), Err(too_large(ceiling)), "alone");
    let one = VecOf { element: Any, min: 0, max: None };
    assert_eq!(one.encode_within(&vec![shared], u64::MAX), Err(too_large(ceiling)), "in an array");
}

#[test]
fn a_null_at_the_root_is_charged_there() {
    // a leaf leaves a null to its container: at the root there is none, so the root charges it
    assert_eq!(Any.encode_within(&Value::Null, 0), Err(too_large(0)), "within 0");
    assert_eq!(Any.encode_within(&Value::Null, 1), Ok(Value::Null), "within its weight");
}

#[test]
fn an_integer_is_checked_by_its_width_then_its_weight_before_it_is_copied() {
    let unbounded = BigIntIn { lo: None, hi: None };
    let wide = BigInt::from(1) << MAX_INTEGER_BITS;
    assert_eq!(
        unbounded.encode_within(&wide, 0),
        Err(ToCborError::Canonical(CanonicalError::IntegerTooWide { limit: MAX_INTEGER_BITS })),
        "its width before the budget"
    );
    // a negative power of two is one bit narrower than its magnitude: -2^MAX_INTEGER_BITS fits, -2^(MAX + 1) does not
    let narrowest = -(BigInt::from(1) << MAX_INTEGER_BITS);
    assert_eq!(unbounded.encode_within(&narrowest, u64::MAX).map(|v| v.weight()), Ok(1 + MAX_INTEGER_BITS / 64));
    assert_eq!(
        unbounded.encode_within(&(narrowest * 2), u64::MAX),
        Err(ToCborError::Canonical(CanonicalError::IntegerTooWide { limit: MAX_INTEGER_BITS })),
        "a negative power of two past the width"
    );
    // 65 bits weigh 2
    let two = BigInt::from(1) << 64_u32;
    assert_eq!(unbounded.encode_within(&two, 1), Err(too_large(1)), "past the budget");
    assert_eq!(unbounded.encode_within(&two, 2).unwrap().weight(), 2, "within it");
}

#[test]
fn a_maps_dropped_nulls_are_charged_to_an_allowance_of_the_budget_or_the_default() {
    let map = TextMapOf(Any);
    let one = BTreeMap::from([(String::from("k"), Value::Null)]);
    // the map's own node is kept; its null member and key are dropped, charged apart
    assert_eq!(map.encode_within(&one, 1), Ok(Value::map(Vec::new()).unwrap()), "a budget of 1");
    let long = BTreeMap::from([("k".repeat(usize::try_from(DEFAULT_ENCODING_WEIGHT).unwrap()), Value::Null)]);
    // the key's length, its node and the null's: 2^24 + 2, past an allowance of 2^24
    assert_eq!(map.encode_within(&long, 1), Err(too_large(DEFAULT_ENCODING_WEIGHT)), "the default allowance");
    assert_eq!(map.encode_within(&long, 1 << 25), Ok(Value::map(Vec::new()).unwrap()), "a larger budget's");
}

#[test]
fn a_maps_values_are_encoded_in_the_encoded_keys_order() {
    // "aa" comes before "z" in a BTreeMap's code-point order, but "z"'s encoding is shorter, so it is written first and
    // its value taken first
    let zeros = TextMapOf(U64In { lo: 0, hi: 0 });
    let range = |bits| {
        mismatch(SchemaReason::IntegerRange {
            negative: false,
            bits,
            lower: Some(IntegerBound::Exact { value: BigInt::from(0u8) }),
            upper: Some(IntegerBound::Exact { value: BigInt::from(0u8) }),
        })
    };
    let map = |entries: &[(&str, u64)]| entries.iter().map(|&(k, v)| (String::from(k), v)).collect::<BTreeMap<_, _>>();
    let both = map(&[("aa", 1), ("z", 5)]);
    assert_eq!(zeros.encode(&both), Err(range(3)), "two values refused: the shorter key's, 5");
    // the map's own node (1), "z"'s value (1) and key (2) pass a budget of 3 before "aa"'s value is taken
    let first = map(&[("aa", 1), ("z", 0)]);
    assert_eq!(zeros.encode_within(&first, 1), Err(too_large(1)), "at the shorter key's value");
    assert_eq!(zeros.encode_within(&first, 3), Err(too_large(3)), "at the shorter key");
    assert_eq!(zeros.encode_within(&first, 4), Err(range(1)), "then the longer key's value");
    // a refused value at the shorter key before the longer key passes the budget
    assert_eq!(zeros.encode_within(&map(&[("aa", 0), ("z", 5)]), 3), Err(range(3)));
    // keys of one UTF-8 length in code-point order; a UTF-8 length, not a UTF-16 one; and code-point order, not UTF-16
    // order, where a supplementary code point meets one in U+E000..U+FFFF
    assert_eq!(zeros.encode(&map(&[("b", 1), ("a", 5)])), Err(range(3)), "\"a\" before \"b\"");
    assert_eq!(zeros.encode(&map(&[("\u{1F600}", 5), ("abc", 1)])), Err(range(1)), "3 bytes before 4");
    assert_eq!(zeros.encode(&map(&[("\u{10000}", 5), ("\u{E000}a", 1)])), Err(range(1)), "U+E000 before U+10000");
    // every value within it: the encoding, its keys in that order, and its weight at the budget
    let fits = map(&[("aa", 0), ("z", 0)]);
    assert_eq!(
        zeros.encode_within(&fits, 8).map(|v| cbor::encode(&v).unwrap()),
        Ok(vec![0xa2, 0x61, 0x7a, 0, 0x62, 0x61, 0x61, 0])
    );
    assert_eq!(zeros.encode_within(&fits, 7), Err(too_large(7)), "the longer key past the budget");
}

/// "a"'s map drops a null under a key of 2^24 - 12 bytes, its weight and the null's 2^24 - 10, which leaves the
/// allowance 10. Within a budget of 20, "b"'s map opens with 15 of it left (the outer map's node, "a"'s, "a" and
/// "b"'s): room for 7 kept entries at 2 each and 5 dropped ones, 12 in all.
fn spent_then(b: BTreeMap<String, Value>) -> BTreeMap<String, BTreeMap<String, Value>> {
    let spent = BTreeMap::from([("k".repeat(usize::try_from(DEFAULT_ENCODING_WEIGHT - 12).unwrap()), Value::Null)]);
    BTreeMap::from([(String::from("a"), spent), (String::from("b"), b)])
}

/// `n` keys "k10", "k11", ... each with a null.
fn nulls(n: usize) -> BTreeMap<String, Value> {
    (0..n).map(|i| (format!("k{}", 10 + i), Value::Null)).collect()
}

#[test]
fn a_map_past_the_entries_its_budget_and_allowance_left_hold_is_refused_by_its_count_as_it_opens() {
    let nested = TextMapOf(TextMapOf(Any));
    assert_eq!(nested.encode_within(&spent_then(nulls(13)), 20), Err(too_large(20)), "13: its count, the budget");
    assert_eq!(
        nested.encode_within(&spent_then(nulls(12)), 20),
        Err(too_large(DEFAULT_ENCODING_WEIGHT)),
        "12: the allowance, at the third dropped key"
    );
    assert_eq!(
        nested.encode_within(&spent_then(nulls(2)), 20).map(|v| cbor::encode(&v).unwrap()),
        Ok(vec![0xa2, 0x61, 0x61, 0xa0, 0x61, 0x62, 0xa0]),
        "2: the allowance spent exactly"
    );
    // 13 kept entries: refused by the count, as 13 nulls are, though the budget alone would refuse the fourth value
    let kept = (0..13).map(|i| (format!("k{}", 10 + i), Value::int(0_u64))).collect();
    assert_eq!(nested.encode_within(&spent_then(kept), 20), Err(too_large(20)), "13 kept");
    // a map's own node is charged before its count: a budget of 0 is passed there, at the outer map
    assert_eq!(nested.encode_within(&spent_then(nulls(13)), 0), Err(too_large(0)), "the outer map's own node");
}

/// [`Any`], counting the values it is given: what a map's encode takes.
struct Counted<'c>(&'c Cell<usize>);

impl Codec for Counted<'_> {
    type Target = Value;
    fn encode_at(&self, value: &Value, at: Encoding<'_>) -> Result<Value, ToCborError> {
        self.0.set(self.0.get() + 1);
        Any.encode_at(value, at)
    }
    fn decode(&self, value: &Value) -> Result<Value, DecodeFailure> {
        Any.decode(value)
    }
}

#[test]
fn a_map_past_its_count_is_refused_before_any_of_its_values_is_taken() {
    // 2^16 entries where 12 fit: refused as "b"'s map opens, in O(1), before its keys are ordered or any value taken
    let taken = Cell::new(0);
    let nested = TextMapOf(TextMapOf(Counted(&taken)));
    assert_eq!(nested.encode_within(&spent_then(nulls(1 << 16)), 20), Err(too_large(20)));
    assert_eq!(taken.get(), 1, "\"a\"'s null, and none of \"b\"'s");
}

#[test]
fn a_text_is_charged_once_before_its_content_and_a_byte_string_after_its_size() {
    let ab = String::from("ab");
    let hex = SizedMatching { pattern: TextPattern::Hex, lo: 0, hi: None };
    assert_eq!(hex.encode_within(&ab, 3), Ok(Value::text("ab")), "a sized pattern's text, charged once");
    assert_eq!(hex.encode_within(&ab, 2), Err(too_large(2)), "past it");
    let zz = String::from("zz");
    assert_eq!(Matching(TextPattern::Hex).encode_within(&zz, 2), Err(too_large(2)), "before the pattern");
    assert_eq!(SizedText { lo: 0, hi: Some(1) }.encode_within(&zz, 2), Err(too_large(2)), "before the length");
    assert_eq!(Text.encode_within(&zz, 3), Ok(Value::text("zz")));
    // a byte string's size first, then the budget, before it is copied
    assert_eq!(
        SizedBytes { lo: 0, hi: Some(1) }.encode_within(&vec![0; 5], 2),
        Err(mismatch(SchemaReason::ByteLength { actual: 5, lower: 0, upper: Some(1) })),
        "the size before the budget"
    );
    assert_eq!(SizedBytes { lo: 0, hi: None }.encode_within(&vec![0; 5], 5), Err(too_large(5)), "then the budget");
}
