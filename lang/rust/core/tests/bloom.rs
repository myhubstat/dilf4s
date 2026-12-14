//! `shared/vectors/bloom_v1.json` (docs/specs/bloom.md): every section, each row's outcome compared whole, refusals as
//! the generated `BloomError`.

#![allow(clippy::unwrap_used, clippy::panic, reason = "tests fail by panicking")]

mod common;

use common::{bytes, load};
use dilf4s_core::bloom::{BloomError, BloomErrorKind, BloomFilter, BloomParams, TAG, item_digest, value_digest};
use dilf4s_core::built::{Step, build};
use dilf4s_core::cbor::TooLarge;
use dilf4s_core::generated::bloom_vectors::{
    BloomCombinationOutcome, BloomCombined, BloomOutcome, BloomRefused, BloomVectors,
};
use dilf4s_core::hash::{DomainTag, Sha256, TaggedHash};
use dilf4s_core::{Value, cbor, hex};

/// A typed value whose encoding is past the encoding ceiling is `TooLarge` with it, as every SDK refuses it, and a
/// filter it was refused from is unchanged (docs/specs/conformance.md section 4).
#[test]
fn a_value_past_the_encoding_ceiling_is_too_large() {
    let encode = |v: &Value| cbor::encode(v).unwrap();
    let pair = encode(&Value::array(vec![Value::text("$"), Value::text("$")]).unwrap());
    // 2^31 nulls in 2^31 - 1 arrays: the encoding is 2^32 - 1 bytes, a few nodes held
    let past = build(&encode(&Value::Null), &[Step::Wrap { template: &pair, times: 31 }]).unwrap();
    let refused = TooLarge { limit: cbor::MAX_ENCODED_BYTES };
    let mut f = BloomFilter::new(params(64, 3));
    assert_eq!(value_digest(&past), Err(refused), "its digest");
    assert_eq!(f.insert_value(&past), Err(refused), "inserting it");
    assert!(f.is_empty(), "a refused insertion sets no bit");
    assert_eq!(f.contains_value(&past), Err(refused), "asking for it");
}

fn vectors() -> BloomVectors {
    load("bloom_v1.json")
}

fn params(m: u64, k: u64) -> BloomParams {
    BloomParams::new(i32::try_from(m).unwrap(), i32::try_from(k).unwrap()).unwrap()
}

fn encoded(f: &BloomFilter) -> String {
    hex::encode(&cbor::encode(&f.to_value().unwrap()).unwrap())
}

/// A filter from its canonical CBOR, which must decode and be accepted.
fn decoded(cbor_hex: &str) -> BloomFilter {
    BloomFilter::from_value(&cbor::decode(&bytes(cbor_hex)).unwrap()).unwrap()
}

fn outcome<T>(r: &Result<T, BloomError>) -> BloomOutcome {
    match r {
        Ok(_) => BloomOutcome::Accepted,
        Err(e) => BloomOutcome::BloomRefused(BloomRefused { error: e.clone() }),
    }
}

fn names<'a>(rows: impl Iterator<Item = &'a String>) -> Vec<&'a str> {
    rows.map(String::as_str).collect()
}

#[test]
fn the_tag_is_a_domain_tag_and_hashes_as_the_core_tagged_hash() {
    let tagged = TaggedHash::<Sha256>::new(DomainTag::new(TAG).unwrap());
    for item in [&b""[..], b"abc", &[0xff; 100]] {
        assert_eq!(item_digest(item), tagged.hash(item), "{item:?}");
    }
}

#[test]
fn indices_are_the_double_hashes_of_the_tagged_digest() {
    let v = vectors();
    assert_eq!(v.indices.len(), 6);
    for row in &v.indices {
        let item = bytes(&row.item);
        let digest = item_digest(&item);
        assert_eq!(hex::encode(digest.as_bytes()), row.digest, "{}", row.item);
        let indices: Vec<u64> = params(row.m, row.k).indices(&digest).collect();
        assert_eq!(indices, row.indices, "{} in {} bits, {} hashes", row.item, row.m, row.k);
    }
}

#[test]
fn filters_encode_count_and_answer_their_queries() {
    let v = vectors();
    assert_eq!(
        names(v.filters.iter().map(|r| &r.name)),
        [
            "an empty ledger filter",
            "a ledger filter of three items",
            "the least filter, 64 bits and one hash, of 40 items: false positives",
            "a ledger filter of typed values",
            "4096 bits and 32 hashes, of one item",
        ]
    );
    for row in &v.filters {
        let mut f = BloomFilter::new(params(row.m, row.k));
        assert!(f.is_empty(), "{}", row.name);
        for item in &row.items {
            f.insert(&bytes(item));
        }
        for value in &row.values {
            f.insert_value(&cbor::decode(&bytes(value)).unwrap()).unwrap();
        }
        assert_eq!(encoded(&f), row.cbor, "{}", row.name);
        assert_eq!(f.set_bits(), row.set_bits, "{}", row.name);
        assert_eq!(f.is_empty(), row.set_bits == 0, "{}", row.name);
        for q in &row.item_queries {
            assert_eq!(f.contains(&bytes(&q.item)), q.contains, "{}: item {}", row.name, q.item);
        }
        for q in &row.value_queries {
            let value = cbor::decode(&bytes(&q.value)).unwrap();
            assert_eq!(f.contains_value(&value), Ok(q.contains), "{}: value {}", row.name, q.value);
            let by_encoding = item_digest(&bytes(&q.value));
            assert_eq!(value_digest(&value), Ok(by_encoding), "{}: a value hashes as its encoding", row.name);
        }
    }
}

#[test]
fn combinations_are_the_union_and_intersection_or_one_mismatch() {
    let v = vectors();
    assert_eq!(
        names(v.combinations.iter().map(|r| &r.name)),
        [
            "two ledger filters sharing an item",
            "an empty ledger filter and one of an item",
            "filters of 2048 and 1024 bits: refused",
            "filters of 4 and 3 hashes: refused",
        ]
    );
    for row in &v.combinations {
        let (left, right) = (decoded(&row.left), decoded(&row.right));
        let (union, intersect) = (left.union(&right), left.intersect(&right));
        let actual = match (&union, &intersect) {
            (Ok(u), Ok(i)) => {
                BloomCombinationOutcome::BloomCombined(BloomCombined { union: encoded(u), intersect: encoded(i) })
            }
            (Err(u), Err(i)) => {
                assert_eq!(u, i, "{}: both refuse alike", row.name);
                BloomCombinationOutcome::BloomRefused(BloomRefused { error: u.clone() })
            }
            _ => panic!("{}: one refused, the other not: {union:?}, {intersect:?}", row.name),
        };
        assert_eq!(actual, row.outcome, "{}", row.name);
    }
}

#[test]
fn params_are_accepted_or_refused_bits_first() {
    let v = vectors();
    assert_eq!(v.params.len(), 16);
    for row in &v.params {
        let p = BloomParams::new(row.m, row.k);
        assert_eq!(outcome(&p), row.outcome, "m {} k {}", row.m, row.k);
        if let Ok(p) = p {
            assert_eq!((i64::from(p.bits()), i64::from(p.hashes())), (i64::from(row.m), i64::from(row.k)));
        }
    }
}

#[test]
fn decodings_refuse_shape_fields_bits_hashes_then_length() {
    let v = vectors();
    assert_eq!(
        names(v.decodings.iter().map(|r| &r.name)),
        [
            "a ledger filter of two items",
            "the least filter, empty",
            "an array: not a map",
            "null: not a map",
            "a map without b",
            "a map with a fourth key",
            "a map of m, k and c",
            "precedence: a map without b, whose m is text: the shape first",
            "an m that is text",
            "a k that is bytes",
            "a b that is text",
            "an m of 2^31, past 32 bits",
            "a k of -2^31 - 1, past 32 bits",
            "an m of -2^31, within 32 bits",
            "precedence: an m of 100, and a b that is text: the fields first",
            "an m of 100, not a power of two",
            "an m of 2^25, over the most bits",
            "precedence: an m of 100, and a k of 0: the bits first",
            "a k of 0",
            "a k of 33",
            "precedence: a k of 0, and an empty b: the hashes first",
            "a b one byte short",
            "a b one byte long",
            "an empty b for 2048 bits",
        ]
    );
    for row in &v.decodings {
        let value = cbor::decode(&bytes(&row.cbor)).unwrap();
        let f = BloomFilter::from_value(&value);
        assert_eq!(outcome(&f), row.outcome, "{}", row.name);
        if let Ok(f) = f {
            assert_eq!(encoded(&f), row.cbor, "{}: re-encodes to the same bytes", row.name);
        }
    }
}

#[test]
fn the_ledger_params_are_the_default_and_valid() {
    assert_eq!(BloomParams::new(2048, 4), Ok(BloomParams::LEDGER));
    assert_eq!(BloomParams::LEDGER.byte_len(), 256);
}

/// The coverage gate of conformance.md §6: every kind of `BloomError` has a row that records it, and no row records a
/// kind the family does not have.
#[test]
fn every_bloom_error_kind_has_a_row() {
    let v = vectors();
    let refused = v
        .params
        .iter()
        .map(|r| &r.outcome)
        .chain(v.decodings.iter().map(|r| &r.outcome))
        .filter_map(|o| match o {
            BloomOutcome::BloomRefused(r) => Some(r.error.kind()),
            BloomOutcome::Accepted => None,
        })
        .chain(v.combinations.iter().filter_map(|r| match &r.outcome {
            BloomCombinationOutcome::BloomRefused(r) => Some(r.error.kind()),
            BloomCombinationOutcome::BloomCombined(_) => None,
        }))
        .collect::<Vec<_>>();
    let missing: Vec<_> = BloomErrorKind::ALL.iter().filter(|k| !refused.contains(k)).collect();
    assert!(missing.is_empty(), "no row pins {missing:?}");
}
