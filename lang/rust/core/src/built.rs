//! The `built-value` recipes of the vector schemas (`shared/schemas/refusal-vectors.cddl`, `jlvm-vectors.cddl`): a
//! value with shared parts, far heavier than its description, given as a leaf and steps. Canonical CBOR cannot share
//! structure, so a vector file describes such a value this way, and every reader builds it with this one function.
//!
//! A step [`Step::Wrap`] replaces, `times` times over, every text `"$"` in its template by the value so far; a step
//! [`Step::Copies`] makes an array of `n` of it. Every occurrence is the one value (an `Arc` clone), so building costs
//! the recipe and the copies' array, never the weight. Nothing here encodes the built value. Never recursive: a
//! template is rebuilt with an explicit stack. The work is bounded however large a step's `times`, as in the Go SDK
//! (`lang/go/core/built.go`).

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::cbor;
use crate::error::CanonicalError;
use crate::value::Value;

/// A step, its template as canonical CBOR.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step<'a> {
    /// Replace every text `"$"` in the template by the value so far, `times` times over.
    Wrap {
        /// The template's canonical CBOR.
        template: &'a [u8],
        /// How many times.
        times: u64,
    },
    /// An array of `n` of the value so far.
    Copies(u64),
}

/// Why a recipe does not build (`build-error` of `shared/schemas/codec-errors.cddl`): a leaf or template that is not
/// canonical CBOR, a value past the depth limit, or more copies than [`MAX_COPIES`], refused before any is made.
pub use crate::error::BuildError;

/// The most copies a [`Step::Copies`] makes: the copies' array is allocated, one handle each, so it is bounded, at
/// `MaxProofWeight` (an array of more copies weighs more than any verifier accepts), as in the Go SDK.
pub const MAX_COPIES: u64 = crate::generated::limits::MAX_PROOF_WEIGHT;

/// The value a recipe describes: its leaf (canonical CBOR), then each step in order.
pub fn build(leaf: &[u8], steps: &[Step<'_>]) -> Result<Value, BuildError> {
    steps.iter().try_fold(cbor::decode(leaf)?, |v, step| match step {
        Step::Wrap { template, times } => wrap(v, &cbor::decode(template)?, *times),
        Step::Copies(n) => {
            let n = usize::try_from(*n)
                .ok()
                .filter(|_| *n <= MAX_COPIES)
                .ok_or(BuildError::TooManyCopies { copies: *n, limit: MAX_COPIES })?;
            Ok(Value::array(vec![v; n])?)
        }
    })
}

/// `times` wraps of `v` in `template`, in work bounded however large `times`: the template `"$"` gives the value
/// unchanged, a template without a `"$"` gives itself, and any other places the value inside a container, so each wrap
/// is deeper than the last (but a first one placing null where a map drops it) and the depth limit ends it within
/// `MAX_DEPTH + 1` wraps. Each short cut gives exactly what the wraps would.
fn wrap(v: Value, template: &Value, times: u64) -> Result<Value, BuildError> {
    if times == 0 || template.as_str() == Some("$") {
        Ok(v)
    } else if holds_placeholder(template) {
        (0..times).try_fold(v, |x, _| fill(template, &x).map_err(BuildError::from))
    } else {
        Ok(template.clone())
    }
}

/// Whether `template` holds the text `"$"` anywhere (a map's values, never its keys), walked with an explicit stack.
fn holds_placeholder(template: &Value) -> bool {
    let mut todo: Vec<&Value> = vec![template];
    while let Some(node) = todo.pop() {
        match node {
            Value::Text(t) if t.as_str() == "$" => return true,
            Value::Array(a) => todo.extend(a.items()),
            Value::Map(m) => todo.extend(m.entries().map(|(_, v)| v)),
            _ => {}
        }
    }
    false
}

/// A node of a template still to rebuild, or a container whose parts are rebuilt and waiting on the results stack.
enum Frame<'t> {
    Enter(&'t Value),
    Array(usize),
    Map(Vec<String>),
}

/// `template` with every text `"$"` replaced by `shared`: a container is rebuilt from its parts ([`fill_all`]).
fn fill(template: &Value, shared: &Value) -> Result<Value, CanonicalError> {
    match template {
        Value::Array(a) => Value::array(fill_all(a.items().iter(), shared)?),
        Value::Map(m) => {
            let keys: Vec<String> = m.entries().map(|(k, _)| String::from(k.as_str())).collect();
            let parts = fill_all(m.entries().map(|(_, v)| v), shared)?;
            Value::map(keys.into_iter().zip(parts))
        }
        other => Ok(placed(other, shared)),
    }
}

/// `node` with a text `"$"` replaced by `shared`, for a node that is not a container.
fn placed(node: &Value, shared: &Value) -> Value {
    match node {
        Value::Text(t) if t.as_str() == "$" => shared.clone(),
        other => other.clone(),
    }
}

/// Each of `items` filled as [`fill`] fills it, in order, rebuilt bottom-up with an explicit stack: each frame leaves
/// exactly one value on the results stack, so it ends holding one value per item.
fn fill_all<'t>(items: impl IntoIterator<Item = &'t Value>, shared: &Value) -> Result<Vec<Value>, CanonicalError> {
    let mut todo: Vec<Frame<'t>> = items.into_iter().map(Frame::Enter).collect();
    todo.reverse();
    let mut done: Vec<Value> = Vec::new();
    while let Some(frame) = todo.pop() {
        match frame {
            Frame::Enter(Value::Array(a)) => {
                todo.push(Frame::Array(a.len()));
                todo.extend(a.items().iter().rev().map(Frame::Enter));
            }
            Frame::Enter(Value::Map(m)) => {
                todo.push(Frame::Map(m.entries().map(|(k, _)| String::from(k.as_str())).collect()));
                let values: Vec<&Value> = m.entries().map(|(_, v)| v).collect();
                todo.extend(values.into_iter().rev().map(Frame::Enter));
            }
            Frame::Enter(other) => done.push(placed(other, shared)),
            Frame::Array(n) => {
                let parts = done.split_off(done.len().saturating_sub(n));
                done.push(Value::array(parts)?);
            }
            Frame::Map(keys) => {
                let parts = done.split_off(done.len().saturating_sub(keys.len()));
                done.push(Value::map(keys.into_iter().zip(parts))?);
            }
        }
    }
    Ok(done)
}

#[cfg(test)]
mod tests {
    use alloc::string::String;
    use alloc::vec;
    use alloc::vec::Vec;

    use super::{BuildError, Step, build, fill};
    use crate::cbor;
    use crate::error::{CanonicalError, NonCanonicalReason};
    use crate::value::{MAX_DEPTH, Value};

    #[test]
    fn doubling_shares_and_templates_place_the_value() {
        let encode = |v: &Value| cbor::encode(v).unwrap();
        let pair = encode(&Value::array(vec![Value::text("$"), Value::text("$")]).unwrap());
        let v = build(&encode(&Value::Null), &[Step::Wrap { template: &pair, times: 40 }]).unwrap();
        assert_eq!(v.weight(), (1u64 << 41) - 1, "2^40 nulls and 2^40 - 1 arrays, built in 40 steps");
        let map = encode(&Value::map([(String::from("k"), Value::text("$"))]).unwrap());
        let wrapped = build(&encode(&Value::int(7)), &[Step::Wrap { template: &map, times: 1 }, Step::Copies(3)]);
        let expected = Value::array(vec![Value::map([(String::from("k"), Value::int(7))]).unwrap(); 3]).unwrap();
        assert_eq!(wrapped.unwrap(), expected);
    }

    /// `times` wraps of `leaf` in `template` one by one, as `build` ran every wrap step before its short cuts.
    fn looped(leaf: &Value, template: &Value, times: u64) -> Result<Value, BuildError> {
        (0..times).try_fold(leaf.clone(), |x, _| fill(template, &x).map_err(BuildError::from))
    }

    fn templates() -> Vec<Value> {
        let arr = |items: Vec<Value>| Value::array(items).unwrap();
        let map =
            |entries: Vec<(&str, Value)>| Value::map(entries.into_iter().map(|(k, v)| (String::from(k), v))).unwrap();
        vec![
            Value::int(9),
            Value::text("x"),
            Value::text("$"),
            Value::bytes(&b"$"[..]),
            arr(vec![]),
            arr(vec![Value::text("$")]),
            arr(vec![Value::text("$"), Value::text("$")]),
            arr(vec![Value::int(1), arr(vec![Value::text("$")])]),
            arr(vec![Value::text("y"), arr(vec![Value::bytes(&b"$"[..])])]),
            map(vec![("k", Value::text("$"))]),
            map(vec![("$", Value::int(1))]),
            map(vec![("a", Value::int(1)), ("b", arr(vec![Value::text("y")]))]),
        ]
    }

    fn leaves() -> Vec<Value> {
        vec![Value::Null, Value::int(5), Value::text("$"), Value::array(vec![Value::int(1), Value::Null]).unwrap()]
    }

    #[test]
    fn a_wrap_step_equals_its_wraps_one_by_one() {
        let encode = |v: &Value| cbor::encode(v).unwrap();
        for template in &templates() {
            for leaf in &leaves() {
                for times in 0..=4 {
                    assert_eq!(
                        build(&encode(leaf), &[Step::Wrap { template: &encode(template), times }]),
                        looped(leaf, template, times),
                        "{leaf:?} wrapped {times} times in {template:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn a_wrap_step_of_any_times_ends_as_its_wraps_end() {
        // past MAX_DEPTH + 1 wraps a template with a "$" has failed for depth, and any other has reached its fixed
        // point (the value, or the template), so these wraps say what u64::MAX of them give: wrapping u64::MAX times
        // one by one would never end
        let encode = |v: &Value| cbor::encode(v).unwrap();
        let past = u64::try_from(MAX_DEPTH).unwrap() + 2;
        for template in &templates() {
            for leaf in &leaves() {
                assert_eq!(
                    build(&encode(leaf), &[Step::Wrap { template: &encode(template), times: u64::MAX }]),
                    looped(leaf, template, past),
                    "{leaf:?} wrapped u64::MAX times in {template:?}"
                );
            }
        }
    }

    #[test]
    fn a_wrap_step_refuses_its_template_before_any_short_cut() {
        // {"k": null}, whose null value no canonical map holds, and "$" with its length in a needless extra byte: each
        // is refused whatever `times`, 0 and the template "$" included, as the wraps one by one decoded it first
        let refused =
            |offset, reason| Err(BuildError::Canonical { cause: CanonicalError::NonCanonical { offset, reason } });
        let leaf = cbor::encode(&Value::int(5)).unwrap();
        for (template, expected) in [
            (&[0xa1, 0x61, 0x6b, 0xf6][..], refused(3, NonCanonicalReason::NullMapValue)),
            (&[0x78, 0x01, 0x24][..], refused(0, NonCanonicalReason::NonShortestArgument)),
        ] {
            for times in [0, 1, u64::MAX] {
                assert_eq!(build(&leaf, &[Step::Wrap { template, times }]), expected, "{template:02x?} {times} times");
            }
        }
    }
}
