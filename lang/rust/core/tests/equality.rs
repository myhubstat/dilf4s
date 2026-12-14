//! Equality against its specification: two values are equal exactly when their canonical encodings are
//! (docs/specs/canonical-encoding.md section 1). Random nested pairs, equal and not, with and without shared parts, maps
//! and arrays, light and heavy, to `MAX_DEPTH`; the equality walk records the heavy pairs (weight 2^16 and up) it has
//! proven equal and skips them when they recur, so sharing, where it sits and who else owns a part must never change
//! an outcome.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::cast_possible_truncation,
    clippy::std_instead_of_alloc,
    clippy::std_instead_of_core,
    reason = "tests fail by panicking, and run with std"
)]

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Barrier};
use std::time::Instant;

use dilf4s_core::{BigInt, MAX_DEPTH, Map, Text, Value, cbor};

/// xorshift64*, seeded: the same pairs on every run.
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

    fn chance(&mut self, percent: u64) -> bool {
        self.below(100) < percent
    }
}

/// The specification: equal canonical encodings.
fn encoded_equal(a: &Value, b: &Value) -> bool {
    cbor::encode(a).unwrap() == cbor::encode(b).unwrap()
}

/// An unshared copy: decoding builds a tree, every node its own allocation.
fn apart(v: &Value) -> Value {
    cbor::decode(&cbor::encode(v).unwrap()).unwrap()
}

/// The kinds of scalar drawn, from a small alphabet so that independent draws often coincide.
fn scalar(rng: &mut Rng) -> Value {
    match rng.below(10) {
        0 => Value::Null,
        1 => Value::Bool(rng.chance(50)),
        2 | 3 => Value::int(rng.below(3)),
        // past one limb, so compared through its payload: weight 1 + bits / 64
        4 => Value::integer((BigInt::from(1) << (64 + rng.below(3) * 200)) + rng.below(2)).unwrap(),
        5 => Value::number(&BigInt::from(rng.below(3) + 1), &BigInt::from(rng.below(2) + 2)).unwrap(),
        6 => Value::text(["", "a", "b", "ab"][rng.below(4) as usize]),
        // 64 bytes and more
        7 => Value::text(["x", "y"][rng.below(2) as usize].repeat(64 + rng.below(2) as usize)),
        8 => Value::bytes(vec![b'a'; rng.below(3) as usize]),
        _ => Value::bytes(vec![b'z'; 64 + rng.below(2) as usize]),
    }
}

/// Which scalars a value is drawn with.
#[derive(Clone, Copy)]
enum Scalars {
    /// Scalars of at most 66 units: every pair of them, and of the containers above them, is light.
    Light,
    /// Now and then a text or byte string of 2^16 units and more: heavy, as is every container above it.
    SomeHeavy,
}

/// A heavy text or byte string, from four contents, so that independent draws often coincide.
fn heavy(rng: &mut Rng) -> Value {
    let n = 65_535 + rng.below(2) as usize;
    if rng.chance(50) { Value::text("h".repeat(n)) } else { Value::bytes(vec![b'h'; n]) }
}

fn leaf(rng: &mut Rng, scalars: Scalars) -> Value {
    match scalars {
        Scalars::SomeHeavy if rng.chance(5) => heavy(rng),
        Scalars::Light | Scalars::SomeHeavy => scalar(rng),
    }
}

/// A random value at most `depth` deep. `pool` holds earlier draws, which are reused (shared) at random when `share` is
/// set.
fn value(rng: &mut Rng, depth: usize, share: bool, scalars: Scalars, pool: &mut Vec<Value>) -> Value {
    if share && !pool.is_empty() && rng.chance(25) {
        return pool[rng.below(pool.len() as u64) as usize].clone();
    }
    let v = if depth == 0 || rng.chance(35) {
        leaf(rng, scalars)
    } else if rng.chance(50) {
        let n = rng.below(4) as usize;
        Value::array((0..n).map(|_| value(rng, depth - 1, share, scalars, pool)).collect()).unwrap()
    } else {
        let n = rng.below(4) as usize;
        let keys = ["k", "l", "m", "n", "o", "p"];
        let entries: Vec<(String, Value)> =
            (0..n).map(|i| (keys[i].to_owned(), value(rng, depth - 1, share, scalars, pool))).collect();
        let map = Map::new(entries).unwrap();
        // an update shares the subtrees it does not change: entries reached through tree nodes of two maps
        if share && map.len() >= 3 && rng.chance(50) {
            let other = map.updated(Text::from("q"), scalar(rng)).unwrap();
            pool.push(Value::Map(other));
        }
        Value::Map(map)
    };
    if share {
        pool.push(v.clone());
    }
    v
}

/// `v` with its leaf at the position `pick` selects (counted in a depth-first walk) replaced by `leaf`, every container
/// on the way rebuilt and every other part kept (shared with `v`); `None` when `v` has fewer leaves.
fn replaced(v: &Value, pick: &mut usize, leaf: &Value) -> Option<Value> {
    match v {
        Value::Array(a) => {
            let items = a.items();
            items.iter().enumerate().find_map(|(i, x)| {
                replaced(x, pick, leaf).map(|y| {
                    let mut out = items.to_vec();
                    out[i] = y;
                    Value::array(out).unwrap()
                })
            })
        }
        // a null value removes the entry, as a map holds none
        Value::Map(m) => {
            m.entries().find_map(|(k, x)| replaced(x, pick, leaf).map(|y| Value::Map(m.updated(k.clone(), y).unwrap())))
        }
        _ if *pick == 0 => Some(leaf.clone()),
        _ => {
            *pick -= 1;
            None
        }
    }
}

fn leaves(v: &Value) -> usize {
    match v {
        Value::Array(a) => a.items().iter().map(leaves).sum(),
        Value::Map(m) => m.values().map(leaves).sum(),
        _ => 1,
    }
}

/// How the second value of a pair is made from the first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Making {
    /// An unshared copy.
    Apart,
    /// One leaf replaced, the rest shared with the first.
    OneLeaf,
    /// One leaf replaced in an unshared copy.
    OneLeafApart,
    /// Drawn independently (its own sharing, if any).
    Independent,
}

/// How many pairs of each making compared equal and unequal.
#[derive(Default, Debug, PartialEq, Eq)]
struct Outcomes {
    equal: std::collections::BTreeMap<Making, usize>,
    unequal: std::collections::BTreeMap<Making, usize>,
}

fn pairs(seed: u64, n: usize, share: bool, scalars: Scalars) -> Vec<(Making, Value, Value)> {
    let mut rng = Rng(seed);
    let mut pool = Vec::new();
    (0..n)
        .map(|i| {
            let making = [Making::Apart, Making::OneLeaf, Making::OneLeafApart, Making::Independent][i % 4];
            let needs_leaf = matches!(making, Making::OneLeaf | Making::OneLeafApart);
            // a value with a leaf to replace, when one is needed: empty containers have none
            let a = loop {
                let a = value(&mut rng, 6, share, scalars, &mut pool);
                if !needs_leaf || leaves(&a) > 0 {
                    break a;
                }
            };
            let b = match making {
                Making::Apart => apart(&a),
                Making::OneLeaf | Making::OneLeafApart => {
                    let base = if making == Making::OneLeaf { a.clone() } else { apart(&a) };
                    let mut pick = rng.below(leaves(&base) as u64) as usize;
                    replaced(&base, &mut pick, &leaf(&mut rng, scalars)).unwrap()
                }
                Making::Independent => value(&mut rng, 6, share, scalars, &mut pool),
            };
            (making, a, b)
        })
        .collect()
}

fn outcomes(pairs: &[(Making, Value, Value)]) -> Outcomes {
    let mut o = Outcomes::default();
    for (making, a, b) in pairs {
        let expected = encoded_equal(a, b);
        assert_eq!(a == b, expected, "{making:?}: {a:?} == {b:?}");
        assert_eq!(b == a, expected, "{making:?}, the other way round: {b:?} == {a:?}");
        assert!(*a == a.clone(), "{making:?}: the first equals itself");
        assert!(*b == apart(b), "{making:?}: the second equals an unshared copy of itself");
        *if expected { &mut o.equal } else { &mut o.unequal }.entry(*making).or_default() += 1;
    }
    o
}

fn counted(entries: [(Making, usize); 4]) -> std::collections::BTreeMap<Making, usize> {
    entries.into_iter().filter(|(_, n)| *n > 0).collect()
}

#[test]
fn equality_is_equality_of_encodings_on_random_trees() {
    let o = outcomes(&pairs(0x5eed_0001, 4000, false, Scalars::Light));
    assert_eq!(
        o,
        Outcomes {
            equal: counted([
                (Making::Apart, 1000),
                (Making::OneLeaf, 53),
                (Making::OneLeafApart, 52),
                (Making::Independent, 18)
            ]),
            unequal: counted([
                (Making::Apart, 0),
                (Making::OneLeaf, 947),
                (Making::OneLeafApart, 948),
                (Making::Independent, 982)
            ]),
        }
    );
}

#[test]
fn equality_is_equality_of_encodings_on_random_values_with_shared_parts() {
    let o = outcomes(&pairs(0x5eed_0002, 4000, true, Scalars::Light));
    assert_eq!(
        o,
        Outcomes {
            equal: counted([
                (Making::Apart, 1000),
                (Making::OneLeaf, 55),
                (Making::OneLeafApart, 44),
                (Making::Independent, 13)
            ]),
            unequal: counted([
                (Making::Apart, 0),
                (Making::OneLeaf, 945),
                (Making::OneLeafApart, 956),
                (Making::Independent, 987)
            ]),
        }
    );
}

#[test]
fn equality_is_equality_of_encodings_on_random_values_with_heavy_and_shared_parts() {
    let pairs = pairs(0x5eed_0006, 1000, true, Scalars::SomeHeavy);
    let heavy = pairs.iter().filter(|(_, a, _)| a.weight() >= 1 << 16).count();
    assert_eq!(heavy, 139, "heavy first values");
    let o = outcomes(&pairs);
    assert_eq!(
        o,
        Outcomes {
            equal: counted([
                (Making::Apart, 250),
                (Making::OneLeaf, 10),
                (Making::OneLeafApart, 11),
                (Making::Independent, 8)
            ]),
            unequal: counted([
                (Making::Apart, 0),
                (Making::OneLeaf, 240),
                (Making::OneLeafApart, 239),
                (Making::Independent, 242)
            ]),
        }
    );
}

/// Holds a clone of random parts of `v` in `held`: owners from outside the compared values.
fn hold(v: &Value, rng: &mut Rng, held: &mut Vec<Value>) {
    if rng.chance(30) {
        held.push(v.clone());
    }
    match v {
        Value::Array(a) => a.items().iter().for_each(|x| hold(x, rng, held)),
        Value::Map(m) => m.values().for_each(|x| hold(x, rng, held)),
        _ => {}
    }
}

/// Every pair again with outside owners added to random parts of both values: the walk never reads them, and they never
/// change what it answers.
#[test]
fn outside_owners_never_change_an_outcome() {
    let pairs = pairs(0x5eed_0003, 2000, true, Scalars::SomeHeavy);
    let mut rng = Rng(0x5eed_0004);
    let expected: Vec<bool> = pairs.iter().map(|(_, a, b)| a == b).collect();
    let mut held: Vec<Value> = Vec::new();
    for (_, a, b) in &pairs {
        hold(a, &mut rng, &mut held);
        hold(b, &mut rng, &mut held);
    }
    let again: Vec<bool> = pairs.iter().map(|(_, a, b)| a == b).collect();
    assert_eq!(again, expected);
    assert_eq!(expected.iter().filter(|e| **e).count(), 541, "equal pairs");
}

/// Threads clone and drop parts of the values while others compare them: owners change mid-comparison, outcomes never.
#[test]
fn concurrent_owners_never_change_an_outcome() {
    let pairs = Arc::new(pairs(0x5eed_0005, 400, true, Scalars::SomeHeavy));
    let expected: Vec<bool> = pairs.iter().map(|(_, a, b)| encoded_equal(a, b)).collect();
    let stop = Arc::new(AtomicBool::new(false));
    let start = Arc::new(Barrier::new(5));
    let churners: Vec<_> = (0..2)
        .map(|t| {
            let (pairs, stop, start) = (Arc::clone(&pairs), Arc::clone(&stop), Arc::clone(&start));
            std::thread::spawn(move || {
                let mut rng = Rng(0x5eed_0100 + t);
                start.wait();
                while !stop.load(Ordering::Relaxed) {
                    let (_, a, _) = &pairs[rng.below(pairs.len() as u64) as usize];
                    let mut held = Vec::new();
                    let mut stack = vec![a];
                    while let Some(v) = stack.pop() {
                        held.push(v.clone());
                        match v {
                            Value::Array(x) => stack.extend(x.items()),
                            Value::Map(m) => stack.extend(m.values()),
                            _ => {}
                        }
                    }
                    drop(held);
                }
            })
        })
        .collect();
    let comparers: Vec<_> = (0..3)
        .map(|_| {
            let (pairs, start, expected) = (Arc::clone(&pairs), Arc::clone(&start), expected.clone());
            std::thread::spawn(move || {
                start.wait();
                for _ in 0..20 {
                    let got: Vec<bool> = pairs.iter().map(|(_, a, b)| a == b).collect();
                    assert_eq!(got, expected);
                }
            })
        })
        .collect();
    for c in comparers {
        c.join().unwrap();
    }
    stop.store(true, Ordering::Relaxed);
    for c in churners {
        c.join().unwrap();
    }
}

/// `[x, x]` nested `k` deep.
fn doubled(leaf: Value, k: usize) -> Value {
    (0..k).fold(leaf, |v, _| Value::array(vec![v.clone(), v]).unwrap())
}

/// A chain to `MAX_DEPTH`: arrays and maps of one container and a few scalars, alternating, over `leaf`.
fn chain(leaf: Value, rng: &mut Rng) -> Value {
    (1..MAX_DEPTH).fold(Value::array(vec![leaf]).unwrap(), |v, level| {
        let side = scalar(rng);
        if level % 2 == 0 {
            Value::array(vec![side, v]).unwrap()
        } else {
            Value::map([("a".to_owned(), side), ("b".to_owned(), v)]).unwrap()
        }
    })
}

#[test]
fn chains_to_the_depth_limit_compare_by_content() {
    let (a, b) = (chain(Value::int(1), &mut Rng(9)), chain(Value::int(1), &mut Rng(9)));
    assert_eq!(a.depth(), MAX_DEPTH, "at the limit");
    assert!(a == b, "built apart");
    assert!(b == a, "built apart, the other way round");
    assert!(a == apart(&b), "and decoded");
    let c = chain(Value::int(2), &mut Rng(9));
    assert!(a != c, "the deepest leaf differs");
    assert!(c != a, "the deepest leaf differs, the other way round");
    assert!(!encoded_equal(&a, &c), "as their encodings do");
    // other side scalars: equal exactly when encoded alike
    let outcomes: Vec<bool> = (10..30).map(|seed| a == chain(Value::int(1), &mut Rng(seed))).collect();
    let encoded: Vec<bool> = (10..30).map(|seed| encoded_equal(&a, &chain(Value::int(1), &mut Rng(seed)))).collect();
    assert_eq!(outcomes, encoded);
}

#[test]
fn doubled_dags_to_the_depth_limit_compare_each_heavy_level_once() {
    let start = Instant::now();
    // weights saturate: no encoding exists, so the outcome is known from the construction
    let k = MAX_DEPTH - 1;
    let (a, b) = (
        doubled(Value::array(vec![Value::int(1)]).unwrap(), k),
        doubled(Value::array(vec![Value::int(1)]).unwrap(), k),
    );
    assert_eq!(a.depth(), MAX_DEPTH);
    assert!(a == b, "equal DAGs built apart");
    let differing = Value::array(vec![doubled(Value::array(vec![Value::int(1)]).unwrap(), k - 1), {
        doubled(Value::array(vec![Value::int(2)]).unwrap(), k - 1)
    }])
    .unwrap();
    assert!(a != differing, "the last leaf differs");
    assert!(differing != a, "the last leaf differs, the other way round");
    assert!(start.elapsed().as_secs() < 2, "took {:?}", start.elapsed());
}

/// Integers equal exactly when their values are, either side of the `i64` cache (a bit length of 64 and up compares the
/// shared payload, below it the cached value), built from a primitive, a `BigInt` and decoding.
#[test]
fn integers_compare_by_value_across_the_cached_range() {
    let two = BigInt::from(2);
    let mut values = vec![BigInt::from(0), BigInt::from(1), BigInt::from(-1)];
    for e in [62u32, 63, 64, 65, 127, 128] {
        let p = num_traits::pow(two.clone(), e as usize);
        for n in [&p - 1, p.clone(), &p + 1] {
            values.push(-n.clone());
            values.push(n);
        }
    }
    let ints: Vec<Value> = values.iter().map(|n| Value::integer(n.clone()).unwrap()).collect();
    let decoded: Vec<Value> = ints.iter().map(apart).collect();
    let mut equal = 0;
    for (i, a) in values.iter().enumerate() {
        for (j, b) in values.iter().enumerate() {
            assert_eq!(ints[i] == ints[j], a == b, "{a} == {b}");
            assert_eq!(ints[i] == decoded[j], a == b, "{a} == decoded {b}");
            equal += usize::from(a == b);
        }
        let Value::Int(n) = &ints[i] else { panic!("an integer") };
        assert_eq!(n.as_small(), i64::try_from(a).ok(), "the cache holds {a} exactly when it fits an i64");
    }
    assert_eq!(values.len(), 39);
    assert_eq!(equal, 39, "the values are distinct: each equals itself alone");
    for (primitive, big) in [(i64::MAX, BigInt::from(i64::MAX)), (i64::MIN, BigInt::from(i64::MIN))] {
        assert!(Value::int(primitive) == Value::integer(big).unwrap(), "{primitive} from a primitive and a BigInt");
    }
}
