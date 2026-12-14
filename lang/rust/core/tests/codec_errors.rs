//! A refused integer is named by its size: its digits would be work no caller pays for.

#![allow(clippy::unwrap_used, clippy::arithmetic_side_effects, reason = "tests fail by panicking")]

use dilf4s_core::codec::{BigBound, BigIntIn, Codec, INT, LiteralInt, ToCborError};
use dilf4s_core::error::{DecodeReason, IntegerBound, SchemaReason};
use dilf4s_core::{BigInt, CanonicalError, Value};

fn huge() -> BigInt {
    BigInt::from(1u8) << 1_000_000u32
}

/// The widest integer a value holds (`MAX_INTEGER_BITS`).
fn widest() -> Value {
    Value::integer((BigInt::from(1u8) << dilf4s_core::MAX_INTEGER_BITS) - 1u8).unwrap()
}

#[test]
fn native_range_refusal_names_the_size() {
    let failure = INT.decode(&widest()).unwrap_err();
    assert_eq!(
        failure.reason,
        DecodeReason::IntegerRange {
            negative: false,
            bits: 33219,
            lower: Some(IntegerBound::Exact { value: -(BigInt::from(1u8) << 64u32) }),
            upper: Some(IntegerBound::Exact { value: (BigInt::from(1u8) << 64u32) - 1u8 }),
        }
    );
    assert_eq!(
        failure.to_string(),
        "<root>: an integer of 33219 bits outside -18446744073709551616..18446744073709551615"
    );
}

#[test]
fn big_range_refusals_name_the_size() {
    let codec = BigIntIn {
        lo: Some(BigBound { negative: false, magnitude: &[] }),
        hi: Some(BigBound { negative: false, magnitude: &[1] }),
    };
    let failure = codec.decode(&widest()).unwrap_err();
    assert_eq!(
        failure.reason,
        DecodeReason::IntegerRange {
            negative: false,
            bits: 33219,
            lower: Some(IntegerBound::Exact { value: BigInt::from(0u8) }),
            upper: Some(IntegerBound::Exact { value: BigInt::from(1u8) }),
        }
    );
    assert_eq!(failure.to_string(), "<root>: an integer of 33219 bits outside 0..1");
    assert_eq!(
        codec.encode(&huge()).unwrap_err(),
        ToCborError::Canonical(CanonicalError::TypeMismatch {
            reason: SchemaReason::IntegerRange {
                negative: false,
                bits: 1_000_001,
                lower: Some(IntegerBound::Exact { value: BigInt::from(0u8) }),
                upper: Some(IntegerBound::Exact { value: BigInt::from(1u8) }),
            }
        })
    );
}

#[test]
fn literal_refusal_names_the_size() {
    let failure = LiteralInt(7).decode(&widest()).unwrap_err();
    assert_eq!(
        failure.reason,
        DecodeReason::IntegerLiteral {
            expected: IntegerBound::Exact { value: BigInt::from(7u8) },
            negative: false,
            actual_bits: 33219
        }
    );
    assert_eq!(failure.to_string(), "<root>: expected 7, got an integer of 33219 bits");
}

#[test]
fn a_range_end_past_128_bits_is_held_by_its_sign_and_width() {
    let wide = BigBound { negative: false, magnitude: &[1; 17] };
    let failure = BigIntIn { lo: Some(wide), hi: None }.decode(&Value::int(1)).unwrap_err();
    assert_eq!(
        failure.reason,
        DecodeReason::IntegerRange {
            negative: false,
            bits: 1,
            lower: Some(IntegerBound::Wide { negative: false, bits: 129 }),
            upper: None
        }
    );
    assert_eq!(failure.to_string(), "<root>: an integer of 1 bits outside <129-bit integer>..");
    let failure = BigIntIn { lo: None, hi: Some(BigBound { negative: true, magnitude: &[1; 17] }) }
        .decode(&Value::int(1))
        .unwrap_err();
    assert_eq!(
        failure.reason,
        DecodeReason::IntegerRange {
            negative: false,
            bits: 1,
            lower: None,
            upper: Some(IntegerBound::Wide { negative: true, bits: 129 })
        }
    );
    assert_eq!(failure.to_string(), "<root>: an integer of 1 bits outside ..-<129-bit integer>");
}

/// -1, 0, 1, 2^k and -2^k as a refusal names them: by sign and magnitude's bit length (conformance.md section 8), so
/// -1 has 1 bit and -2^k has k + 1, where Java's `bitLength` gives 0 and k.
#[test]
fn a_refused_integer_is_named_by_its_sign_and_magnitudes_bit_length() {
    let pow = |k: u32| BigInt::from(1u8) << k;
    let cases: [(BigInt, bool, u64); 8] = [
        (BigInt::from(-1), true, 1),
        (BigInt::from(0u8), false, 0),
        (BigInt::from(1u8), false, 1),
        (pow(64), false, 65),
        (-pow(64), true, 65),
        (-pow(64) + 1u8, true, 64),
        (pow(200), false, 201),
        (-pow(200), true, 201),
    ];
    let only_five = BigIntIn {
        lo: Some(BigBound { negative: false, magnitude: &[5] }),
        hi: Some(BigBound { negative: false, magnitude: &[5] }),
    };
    let five = || Some(IntegerBound::Exact { value: BigInt::from(5u8) });
    for (n, negative, bits) in cases {
        let value = Value::integer(n.clone()).unwrap();
        assert_eq!(
            only_five.decode(&value).unwrap_err().reason,
            DecodeReason::IntegerRange { negative, bits, lower: five(), upper: five() },
            "decoding {n}"
        );
        assert_eq!(
            only_five.encode(&n).unwrap_err(),
            ToCborError::Canonical(CanonicalError::TypeMismatch {
                reason: SchemaReason::IntegerRange { negative, bits, lower: five(), upper: five() }
            }),
            "encoding {n}"
        );
        assert_eq!(
            LiteralInt(5).decode(&value).unwrap_err().reason,
            DecodeReason::IntegerLiteral {
                expected: IntegerBound::Exact { value: BigInt::from(5u8) },
                negative,
                actual_bits: bits
            },
            "the literal 5 against {n}"
        );
    }
    let failure = INT.decode(&Value::integer(-pow(64) - 1u8).unwrap()).unwrap_err();
    assert_eq!(
        failure.to_string(),
        "<root>: a negative integer of 65 bits outside -18446744073709551616..18446744073709551615"
    );
}

/// A range's end past 128 bits of two's complement is held by its sign and magnitude's bit length: -2^128 is still
/// exact, and -2^129 is 130 bits wide.
#[test]
fn a_wide_end_is_named_by_its_sign_and_magnitudes_bit_length() {
    const TWO_TO_128: &[u8] = &[1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    const TWO_TO_129: &[u8] = &[2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let (two_to_128, two_to_129) = (TWO_TO_128, TWO_TO_129);
    let decode = |negative: bool, magnitude: &'static [u8]| {
        BigIntIn { lo: Some(BigBound { negative, magnitude }), hi: None }.decode(&Value::int(-1)).map(|_| ())
    };
    let lower = |e: Result<(), dilf4s_core::DecodeFailure>| match e.map_err(|f| f.reason) {
        Err(DecodeReason::IntegerRange { lower, .. }) => lower,
        _ => None,
    };
    assert_eq!(lower(decode(true, two_to_128)), None, "-1 is within -2^128..");
    assert_eq!(lower(decode(false, two_to_128)), Some(IntegerBound::Wide { negative: false, bits: 129 }));
    assert_eq!(decode(true, two_to_129), Ok(()), "-1 is within -2^129..");
    assert_eq!(
        BigIntIn { lo: None, hi: Some(BigBound { negative: true, magnitude: two_to_129 }) }
            .decode(&Value::int(-1))
            .unwrap_err()
            .reason,
        DecodeReason::IntegerRange {
            negative: true,
            bits: 1,
            lower: None,
            upper: Some(IntegerBound::Wide { negative: true, bits: 130 })
        }
    );
    assert_eq!(
        BigIntIn { lo: None, hi: Some(BigBound { negative: true, magnitude: two_to_128 }) }
            .decode(&Value::int(-1))
            .unwrap_err()
            .reason,
        DecodeReason::IntegerRange {
            negative: true,
            bits: 1,
            lower: None,
            upper: Some(IntegerBound::Exact { value: -(BigInt::from(1u8) << 128u32) })
        }
    );
}
