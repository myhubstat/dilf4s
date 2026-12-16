//! A reference node count, weight and payload, straight from their definitions (docs/specs/jlvm.md section 2): the
//! oracle the cached [`Value::nodes`] and [`Value::weight`] are checked against.

#![allow(clippy::arithmetic_side_effects, reason = "exact counts in u128, far from overflow")]

use std::collections::HashMap;

use dilf4s_core::codec::BigInt;
use dilf4s_core::value::{MAX_WEIGHT, Value};

/// A value's node count, weight and payload, exactly: never saturated.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counted {
    /// One per null, boolean, integer, text and byte string, two per rational, one per array and map, one per map key.
    pub nodes: u128,
    /// The nodes and the payload.
    pub weight: u128,
    /// The UTF-8 bytes of each text and key, the bytes of each byte string, and each number part's 64-bit limbs past
    /// its first.
    pub payload: u128,
}

impl Counted {
    const fn scalar(nodes: u128, payload: u128) -> Self {
        Self { nodes, weight: nodes + payload, payload }
    }

    fn plus(self, other: Self) -> Self {
        Self {
            nodes: self.nodes + other.nodes,
            weight: self.weight + other.weight,
            payload: self.payload + other.payload,
        }
    }
}

/// Java's `BigInteger.bitLength`, from the integer itself: `n`'s bits for `n >= 0`, and `-n - 1`'s for `n < 0`.
fn java_bit_length(n: &BigInt) -> u64 {
    let zero = BigInt::from(0);
    if *n < zero { (-n - BigInt::from(1)).bits() } else { n.bits() }
}

/// A number part's 64-bit limbs past its first.
fn limbs(n: &BigInt) -> u128 {
    u128::from(java_bit_length(n) / 64)
}

fn length(n: usize) -> u128 {
    u128::try_from(n).unwrap_or_else(|e| panic!("a length past u128: {e}"))
}

/// `v` counted from its definition, by recursion. A shared array's storage is counted once and then read from `memo`,
/// keyed by its address, which is the identity of its (immutable) contents while `v` is alive: so a value built with
/// shared arrays, `2^31` nodes in 31 arrays, is counted in 31 steps. Maps are not memoised.
pub fn counted(v: &Value, memo: &mut HashMap<*const Value, Counted>) -> Counted {
    match v {
        Value::Null | Value::Bool(_) => Counted::scalar(1, 0),
        Value::Int(n) => Counted::scalar(1, limbs(n.as_bigint())),
        Value::Rational(r) => Counted::scalar(2, limbs(r.numerator()) + limbs(r.denominator())),
        Value::Text(t) => Counted::scalar(1, length(t.as_str().len())),
        Value::Bytes(b) => Counted::scalar(1, length(b.len())),
        Value::Array(a) => {
            let items = a.items();
            if let Some(seen) = memo.get(&items.as_ptr()).filter(|_| !items.is_empty()) {
                return *seen;
            }
            let c = items.iter().fold(Counted::scalar(1, 0), |c, x| c.plus(counted(x, memo)));
            if !items.is_empty() {
                memo.insert(items.as_ptr(), c);
            }
            c
        }
        Value::Map(m) => m.entries().fold(Counted::scalar(1, 0), |c, (k, x)| {
            c.plus(Counted::scalar(1, length(k.as_str().len()))).plus(counted(x, memo))
        }),
    }
}

/// An exact count as a saturated one: at most [`MAX_WEIGHT`].
pub fn saturated(n: u128) -> u64 {
    u64::try_from(n.min(u128::from(MAX_WEIGHT))).unwrap_or(MAX_WEIGHT)
}

/// Why a value's cached count disagrees with its definition.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Disagreement {
    /// The cached nodes are not the reference's, saturated.
    Nodes { cached: u64, reference: u64 },
    /// The cached weight is not the reference's, saturated.
    Weight { cached: u64, reference: u64 },
    /// More nodes than weight.
    NodesOverWeight { nodes: u64, weight: u64 },
    /// An unsaturated weight less its nodes is not its payload.
    Payload { difference: u64, payload: u128 },
}

/// Checks `v`'s cached [`Value::nodes`] and [`Value::weight`] against [`counted`]: each equal to the reference,
/// saturated; the nodes never over the weight; and, below saturation, the weight less the nodes is the payload. Returns
/// the reference count.
pub fn agrees(v: &Value) -> Result<Counted, Disagreement> {
    let c = counted(v, &mut HashMap::new());
    let (nodes, weight) = (v.nodes(), v.weight());
    let expected = (saturated(c.nodes), saturated(c.weight));
    if nodes != expected.0 {
        return Err(Disagreement::Nodes { cached: nodes, reference: expected.0 });
    }
    if weight != expected.1 {
        return Err(Disagreement::Weight { cached: weight, reference: expected.1 });
    }
    if nodes > weight {
        return Err(Disagreement::NodesOverWeight { nodes, weight });
    }
    let difference = weight - nodes;
    if c.weight < u128::from(MAX_WEIGHT) && u128::from(difference) != c.payload {
        return Err(Disagreement::Payload { difference, payload: c.payload });
    }
    Ok(c)
}
