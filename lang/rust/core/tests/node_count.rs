//! The node count cached beside the weight ([`Value::nodes`]): equal to a count from its definition
//! (`common::nodes`), never over the weight, and the weight less it is the payload; the same whichever constructor or
//! reader built the value. Checked over generated values, edge values, and every value of
//! `shared/vectors/canonical_encoding_v4.json`.

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::indexing_slicing,
    reason = "tests fail by panicking, and generate values with plain arithmetic"
)]

extern crate alloc;

mod common;

use alloc::collections::BTreeMap;

use common::nodes::{Counted, agrees};
use common::{bytes, load};
use dilf4s_core::built::{Step, build};
use dilf4s_core::codec::{Any, BigInt, Codec, TextMapOf, VecOf};
use dilf4s_core::generated::canonical_vectors::{CanonicalJsonCase, CanonicalTypedMapRow, CanonicalVectors};
use dilf4s_core::value::{Array, MAX_DEPTH, MAX_INTEGER_BITS, MAX_RATIONAL_BITS, MAX_WEIGHT, Map, Text, Value};
use dilf4s_core::{cbor, json};

/// xorshift64*: deterministic, no dependency.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }

    fn pick<'a, T>(&mut self, of: &'a [T]) -> &'a T {
        &of[self.below(of.len() as u64) as usize]
    }
}

/// An integer of about `bits` bits, either sign; at the limb boundaries, `±2^k` and `±2^k - 1`, half the time.
fn integer(rng: &mut Rng, bits: u64) -> BigInt {
    let power = BigInt::from(1) << bits;
    let magnitude = match rng.below(4) {
        0 | 1 => (0..bits.div_ceil(64)).fold(BigInt::from(0), |n, _| (n << 64) + BigInt::from(rng.next())) % &power,
        2 => power,
        _ => power - BigInt::from(1),
    };
    if rng.below(2) == 0 { -magnitude } else { magnitude }
}

const WIDTHS: [u64; 9] = [0, 1, 7, 62, 63, 64, 65, 128, 700];
const KEYS: [&str; 8] = ["", "a", "b", "ab", "é", "key", "😀", "a longer key"];
const PIECES: [&str; 5] = ["a", "é", "😀", "\u{7f}", "xyz"];

/// What a generated value's nodes hold, counted over every node: the kinds the sample covers.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Tally {
    scalars: usize,
    integers: usize,
    rationals: usize,
    texts: usize,
    byte_strings: usize,
    arrays: usize,
    maps: usize,
}

/// A value of nesting at most `depth`.
fn value(rng: &mut Rng, depth: usize, tally: &mut Tally) -> Value {
    let kinds = if depth == 0 { 6 } else { 8 };
    match rng.below(kinds) {
        0 => {
            tally.scalars += 1;
            if rng.below(3) == 0 { Value::Null } else { Value::Bool(rng.below(2) == 0) }
        }
        1 => {
            tally.integers += 1;
            let bits = *rng.pick(&WIDTHS);
            Value::integer(integer(rng, bits)).unwrap()
        }
        2 => {
            let (nb, db) = (*rng.pick(&WIDTHS), *rng.pick(&WIDTHS));
            let n = integer(rng, nb);
            let d = Some(integer(rng, db)).filter(|d| *d != BigInt::from(0)).unwrap_or_else(|| BigInt::from(3));
            let v = Value::number(&n, &d).unwrap();
            match v {
                Value::Rational(_) => tally.rationals += 1,
                _ => tally.integers += 1,
            }
            v
        }
        3 => {
            tally.texts += 1;
            let n = rng.below(12);
            Value::text((0..n).map(|_| *rng.pick(&PIECES)).collect::<String>())
        }
        4 => {
            tally.byte_strings += 1;
            let n = rng.below(40);
            Value::bytes((0..n).map(|_| rng.next() as u8).collect::<Vec<u8>>())
        }
        5 => {
            tally.integers += 1;
            Value::int(rng.next() as i64)
        }
        6 => {
            tally.arrays += 1;
            let n = rng.below(6);
            Value::array((0..n).map(|_| value(rng, depth - 1, tally)).collect()).unwrap()
        }
        _ => {
            tally.maps += 1;
            let n = rng.below(6);
            let mut entries: BTreeMap<String, Value> = BTreeMap::new();
            for _ in 0..n {
                let k = (*rng.pick(&KEYS)).to_string();
                let v = value(rng, depth - 1, tally);
                entries.insert(k, v);
            }
            Value::map(entries).unwrap()
        }
    }
}

/// `v`'s count against the reference, as an assertion naming the case.
fn check(case: &str, v: &Value) -> Counted {
    agrees(v).unwrap_or_else(|d| panic!("{case}: {d:?}"))
}

/// `v` built again through every other constructor and reader that builds its kind, each with `v`'s nodes and weight:
/// its canonical CBOR decoded; its JSON parsed, when it has one; an array through the typed encoder's arrays; a map
/// through the typed encoder's maps, and one update at a time, in reverse order, and each key removed against a map
/// built without it.
fn rebuilt(case: &str, v: &Value) -> usize {
    let same = |how: &str, w: &Value| {
        assert!(w == v, "{case}: {how}: the same value");
        assert_eq!((w.nodes(), w.weight()), (v.nodes(), v.weight()), "{case}: {how}: nodes and weight");
    };
    let decoded = cbor::decode(&cbor::encode(v).unwrap()).unwrap();
    same("decoded", &decoded);
    let mut ways = 1;
    if let Ok(text) = json::render_within(v, usize::MAX) {
        same("parsed", &json::parse(&text).unwrap());
        ways += 1;
    }
    match v {
        Value::Array(a) => {
            let encoded = VecOf { element: Any, min: 0, max: None }.encode(&a.items().to_vec()).unwrap();
            same("encoded", &encoded);
            same("constructed", &Value::Array(Array::new(a.items().to_vec()).unwrap()));
            ways += 2;
        }
        Value::Map(m) => {
            let entries: BTreeMap<String, Value> = m.clone().into_entries().into_iter().collect();
            same("encoded", &TextMapOf(Any).encode(&entries).unwrap());
            let updated = m
                .entries()
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .fold(Map::new([]).unwrap(), |acc, (k, x)| acc.updated(k.clone(), x.clone()).unwrap());
            same("updated", &Value::Map(updated));
            for (k, _) in m.entries() {
                let removed = Value::Map(m.removed(k.as_str()));
                let without = Value::map(
                    entries.iter().filter(|(e, _)| e.as_str() != k.as_str()).map(|(e, x)| (e.clone(), x.clone())),
                )
                .unwrap();
                assert!(removed == without, "{case}: without {k:?}");
                assert_eq!(
                    (removed.nodes(), removed.weight()),
                    (without.nodes(), without.weight()),
                    "{case}: without {k:?}: nodes and weight"
                );
                check(case, &removed);
            }
            ways += 2;
        }
        _ => {}
    }
    ways
}

/// Generated values of every kind, nested to 4: each value's count is the reference's, and every way of building it
/// again gives the same count.
#[test]
fn generated_values_count_as_their_definition() {
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    let mut tally = Tally::default();
    let mut ways = 0;
    let mut payload = 0u128;
    for i in 0..3000 {
        let v = value(&mut rng, 4, &mut tally);
        let case = format!("value {i}");
        payload += check(&case, &v).payload;
        ways += rebuilt(&case, &v);
    }
    assert_eq!(
        tally,
        Tally { scalars: 924, integers: 2049, rationals: 706, texts: 906, byte_strings: 936, arrays: 867, maps: 789 },
        "the kinds generated"
    );
    assert_eq!((ways, payload), (6454, 35_209), "the rebuilds checked, and the payload counted");
}

/// The limb boundaries of numbers, the widest numbers, multi-byte text, keys, empty containers, the deepest nesting,
/// and shared values at and past saturation: each against the reference and against its count written out.
#[test]
fn edge_values_count_as_their_definition() {
    let pow = |k: u64| BigInt::from(1) << k;
    let doubled = |k: usize| (0..k).fold(Value::text("a"), |v, _| Value::array(vec![v.clone(), v]).unwrap());
    let chain = (0..MAX_DEPTH).fold(Value::int(7), |v, _| Value::array(vec![v]).unwrap());
    let widest_int = pow(MAX_INTEGER_BITS) - BigInt::from(1);
    let widest_part = pow(MAX_RATIONAL_BITS) - BigInt::from(1);
    let cases: Vec<(&str, Value, u64, u64)> = vec![
        ("null", Value::Null, 1, 1),
        ("true", Value::Bool(true), 1, 1),
        ("-2^63: 63 bits", Value::integer(-pow(63)).unwrap(), 1, 1),
        ("-2^63 - 1: 64 bits", Value::integer(-pow(63) - BigInt::from(1)).unwrap(), 1, 2),
        ("2^63 - 1", Value::integer(pow(63) - BigInt::from(1)).unwrap(), 1, 1),
        ("2^64", Value::integer(pow(64)).unwrap(), 1, 2),
        ("the widest integer", Value::integer(widest_int).unwrap(), 1, 1 + MAX_INTEGER_BITS / 64),
        ("1/3", Value::number(&BigInt::from(1), &BigInt::from(3)).unwrap(), 2, 2),
        ("1/2^64", Value::number(&BigInt::from(1), &pow(64)).unwrap(), 2, 3),
        (
            "the widest rational",
            Value::number(&widest_part, &(widest_part.clone() - BigInt::from(1))).unwrap(),
            2,
            2 + 2 * (MAX_RATIONAL_BITS / 64),
        ),
        ("empty text", Value::text(""), 1, 1),
        ("a, é and 😀: 7 bytes", Value::text("a\u{e9}\u{1F600}"), 1, 8),
        ("empty bytes", Value::bytes(Vec::new()), 1, 1),
        ("3 bytes", Value::bytes(vec![1, 2, 3]), 1, 4),
        ("[]", Value::array(Vec::new()).unwrap(), 1, 1),
        ("{}", Value::map(Vec::<(String, Value)>::new()).unwrap(), 1, 1),
        ("{\"ab\": \"cde\"}", Value::map([("ab".to_string(), Value::text("cde"))]).unwrap(), 3, 8),
        ("{\"\": null}: the null dropped", Value::map([(String::new(), Value::Null)]).unwrap(), 1, 1),
        (
            "[[], {}, 1/3]",
            Value::array(vec![
                Value::array(Vec::new()).unwrap(),
                Value::map(Vec::<(String, Value)>::new()).unwrap(),
                Value::number(&BigInt::from(1), &BigInt::from(3)).unwrap(),
            ])
            .unwrap(),
            5,
            5,
        ),
        ("256 arrays around 7", chain, 257, 257),
        ("2^61 shared texts", doubled(61), (1 << 62) - 1, 3 * (1 << 61) - 1),
        ("2^62 shared texts: 2^63 - 1 nodes", doubled(62), MAX_WEIGHT, MAX_WEIGHT),
        ("2^63 shared texts: saturated", doubled(63), MAX_WEIGHT, MAX_WEIGHT),
        ("beside a saturated array", Value::array(vec![doubled(63), Value::int(1)]).unwrap(), MAX_WEIGHT, MAX_WEIGHT),
    ];
    for (case, v, nodes, weight) in &cases {
        assert_eq!((v.nodes(), v.weight()), (*nodes, *weight), "{case}: nodes and weight");
        check(case, v);
    }
    assert_eq!(cases.len(), 24, "edge cases");
}

/// Every value `canonical_encoding_v4.json` holds: each accepted JSON row's value, parsed and decoded (the same value,
/// with the same count); each model row's and render refusal's decoded value; each limit row's value, built with shared
/// parts; and each accepted typed map's output.
#[test]
fn canonical_vector_values_count_as_their_definition() {
    let v: CanonicalVectors = load("canonical_encoding_v4.json");
    let mut checked = (0, 0, 0, 0, 0);
    for case in &v.json {
        if let CanonicalJsonCase::CanonicalJsonAccepted(c) = case {
            let parsed = json::parse(&c.json).unwrap();
            let decoded = cbor::decode(&bytes(&c.cbor)).unwrap();
            assert!(parsed == decoded, "{}: parsed and decoded", c.json);
            assert_eq!(check(&c.json, &parsed), check(&c.json, &decoded), "{}: parsed and decoded", c.json);
            assert_eq!(parsed.nodes(), decoded.nodes(), "{}: parsed and decoded nodes", c.json);
            checked.0 += 1;
        }
    }
    for c in &v.model {
        check(&c.value, &cbor::decode(&bytes(&c.cbor)).unwrap());
        checked.1 += 1;
    }
    for c in &v.render_rejections {
        check(&c.cbor, &cbor::decode(&bytes(&c.cbor)).unwrap());
        checked.2 += 1;
    }
    for c in &v.limits {
        let templates: Vec<(Vec<u8>, u64)> = c.steps.iter().flatten().map(|w| (bytes(&w.template), w.times)).collect();
        let steps: Vec<Step<'_>> = templates.iter().map(|(t, n)| Step::Wrap { template: t, times: *n }).collect();
        check(&c.name, &build(&bytes(&c.value), &steps).unwrap());
        checked.3 += 1;
    }
    for row in &v.typed_maps {
        let (name, output) = match row {
            CanonicalTypedMapRow::CanonicalTypedMapCase(c) => (&c.name, &c.output),
            CanonicalTypedMapRow::CanonicalTypedNullMapsCase(c) => (&c.name, &c.output),
        };
        if let Some(o) = output {
            check(name, &cbor::decode(&bytes(o)).unwrap());
            checked.4 += 1;
        }
    }
    assert_eq!(
        checked,
        (71, 11, 3, 28, 2),
        "accepted JSON rows (two values each), model rows, render refusals, limit rows and accepted typed maps"
    );
}

/// The count lives in an array's shared storage, not beside its weight, so caching it grew no value: a [`Value`] is
/// still 32 bytes and an [`Array`] 24.
#[cfg(target_pointer_width = "64")]
#[test]
fn caching_the_count_grows_no_value() {
    assert_eq!(size_of::<Value>(), 32, "a value");
    assert_eq!(size_of::<Array>(), 24, "an array");
    assert_eq!(size_of::<Map>(), 16, "a map");
    assert_eq!(size_of::<Text>(), 24, "a text");
}
