//! Operations on already-evaluated values (`PureOps.scala`). Typing is strict: a value of the wrong kind is a `Type`
//! error, never coerced; the one exception is metakit's handling of an absent value (null) in `in`, `intersect`,
//! `startsWith`, `endsWith`, `keys`, `values`, `entries`, `cat` and `join`.
//!
//! Each operation checks its arguments in the reference's order (its `tupled`/`traverse` are fail-fast, left to
//! right), so the first error is the same.

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::cmp::Ordering;

use alloc::sync::Arc;
use dilf4s_core::hash::HashAlgorithm;
use dilf4s_core::json::decimal;

use dilf4s_core::value::Text;
use dilf4s_core::{BigInt, Value};
use num_bigint::Sign;
use num_traits::{Signed, ToPrimitive, Zero};

use crate::error::{
    ArgumentCount, ArithmeticReason, DomainReason, JlvmError, LimitReason, MalformedReason, OperationForm, Raise, Role,
    TypeReason, ValueKind, kind_of,
};
use crate::op::Op;
use crate::ratio::Ratio;
use crate::values::{
    self, MAX_NUMBER_BITS, MAX_WEIGHT, bit_length, bounded, comparable, compare, count_usize, distinct, integer, kind,
    num, numeric, text, truthy, within,
};

type Result<T> = core::result::Result<T, JlvmError>;

/// The largest exponent magnitude `pow` accepts.
pub const MAX_EXPONENT: u64 = dilf4s_core::generated::limits::JLVM_MAX_EXPONENT;

/// The largest `int_to_bytes` width.
pub const MAX_INT_BYTES: u64 = dilf4s_core::generated::limits::JLVM_MAX_INT_BYTES;

fn n_args(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

/// Applies a strict operation (one with [`Op::is_strict`]) other than `+`, `*`, `cat` and `join`'s charged steps, which
/// the machine runs itself; for those it is the uncharged reference.
pub(crate) fn apply(op: Op, args: Vec<Value>) -> Result<Value> {
    match op {
        Op::Not => unary(op, args, |v| Ok(Value::Bool(!truthy(&v)))),
        Op::Truthy => unary(op, args, |v| Ok(Value::Bool(truthy(&v)))),
        Op::Eq | Op::StrictEq => binary(op, args, |a, b| Ok(Value::Bool(a == b))),
        Op::Ne | Op::StrictNe => binary(op, args, |a, b| Ok(Value::Bool(a != b))),
        Op::Lt => ordering(op, &args, Ordering::is_lt, true),
        Op::Le => ordering(op, &args, Ordering::is_le, true),
        Op::Gt => ordering(op, &args, Ordering::is_gt, false),
        Op::Ge => ordering(op, &args, Ordering::is_ge, false),
        Op::Add | Op::Mul => total(op, &args),
        Op::Min => fold(op, &args, |a, b| a.cmp(b).is_le()),
        Op::Max => fold(op, &args, |a, b| a.cmp(b).is_ge()),
        Op::Sub => subtract(op, &args),
        Op::Div => num_binary(op, args, |a, b| a.div(&b).ok_or_else(|| division_by_zero(op))),
        Op::Mod => num_binary(op, args, |a, b| a.rem(&b).ok_or_else(|| division_by_zero(op))),
        Op::Pow => num_binary(op, args, |a, b| power(op, &a, &b)),
        Op::Abs => num_unary(op, args, |r| r.abs()),
        Op::Round => num_unary(op, args, |r| Ratio::integer(r.round_half_even())),
        Op::RoundHalfUp => num_unary(op, args, |r| Ratio::integer(r.round_half_up())),
        Op::Floor => num_unary(op, args, |r| Ratio::integer(r.floor())),
        Op::Ceil => num_unary(op, args, |r| Ratio::integer(r.ceil())),
        Op::Cat => cat(op, args),
        Op::Substr => substr(op, &args),
        Op::Lower => unary(op, args, |v| str(op, v).and_then(|s| text(op, s.to_ascii_lowercase()))),
        Op::Upper => unary(op, args, |v| str(op, v).and_then(|s| text(op, s.to_ascii_uppercase()))),
        Op::Trim => unary(op, args, |v| str(op, v).and_then(|s| text(op, String::from(values::trim(&s))))),
        Op::StartsWith | Op::EndsWith => affix(op, &args),
        Op::Join => joining(args).and_then(|j| joined(&j)),
        Op::Split => split(op, args),
        Op::Length => unary(op, args, |v| length(op, &v)),
        Op::Merge => merge(op, args),
        Op::In => binary(op, args, |n, h| contains(op, &n, &h)),
        Op::Intersect => binary(op, args, |a, b| subset(op, &a, &b)),
        // the bound is read from the borrowed array: taking its items copies a shared one
        Op::Unique => unary(op, args, |v| {
            values::dedup_bounded(op, arr_ref(op, &v)?)?;
            arr(op, v).and_then(|vs| values::array(op, distinct(op, vs)?))
        }),
        Op::Reverse => unary(op, args, |v| {
            arr(op, v).and_then(|mut vs| {
                vs.reverse();
                values::array(op, vs)
            })
        }),
        Op::Flatten => unary(op, args, |v| arr(op, v).and_then(|vs| values::array(op, spread_all(vs)))),
        Op::Slice => slice(op, &args),
        Op::Count => unary(op, args, |v| arr(op, v).map(|vs| count_usize(vs.len()))),
        Op::Keys | Op::Values | Op::Entries => listing(op, args),
        Op::Get => get(op, &args),
        Op::Has => binary(op, args, |m, k| {
            let o = obj(op, &m)?;
            let key = str_ref(op, &k)?;
            Ok(Value::Bool(o.get(key).is_some()))
        }),
        Op::Set => set(op, args),
        Op::Unset => binary(op, args, |m, k| {
            let o = record(op, m)?;
            let key = text_key(op, k)?;
            // the map it builds is a result, bounded as set's is (jlvm.md section 2)
            bounded(op, Value::Map(o.removed(&key)))
        }),
        Op::Exists => Ok(Value::Bool(!args.contains(&Value::Null))),
        Op::TypeOf => unary(op, args, |v| text(op, String::from(kind(&v)))),
        Op::Hex => unary(op, args, |v| {
            raw_bytes(op, v).and_then(|b| {
                let mut s = String::from("0x");
                s.push_str(&dilf4s_core::hex::encode(&b));
                text(op, s)
            })
        }),
        Op::Unhex => unary(op, args, |v| hex_bytes(op, v).and_then(|b| bounded(op, Value::Bytes(b)))),
        Op::HexToInt => unary(op, args, |v| hex_bytes(op, v).and_then(|b| unsigned_int(op, &b))),
        Op::BytesToInt => unary(op, args, |v| raw_bytes(op, v).and_then(|b| unsigned_int(op, &b))),
        Op::IntToBytes => int_to_bytes(op, &args),
        Op::Sha256 => unary(op, args, |v| digest(op, HashAlgorithm::Sha256, &v)),
        Op::Sha3_256 => unary(op, args, |v| digest(op, HashAlgorithm::Sha3_256, &v)),
        Op::Keccak256 => unary(op, args, |v| digest(op, HashAlgorithm::Keccak256, &v)),
        Op::Blake2b256 => unary(op, args, |v| digest(op, HashAlgorithm::Blake2b256, &v)),
        _ => Err(JlvmError::malformed(MalformedReason::UnsupportedOperation { op, form: OperationForm::Strict })),
    }
}

// ---- argument shapes

fn unary(op: Op, args: Vec<Value>, f: impl FnOnce(Value) -> Result<Value>) -> Result<Value> {
    let n = args.len();
    match <[Value; 1]>::try_from(args) {
        Ok([a]) => f(a),
        Err(_) => Err(JlvmError::arity(op, ArgumentCount::Exactly(1), n)),
    }
}

fn binary(op: Op, args: Vec<Value>, f: impl FnOnce(Value, Value) -> Result<Value>) -> Result<Value> {
    let n = args.len();
    match <[Value; 2]>::try_from(args) {
        Ok([a, b]) => f(a, b),
        Err(_) => Err(JlvmError::arity(op, ArgumentCount::Exactly(2), n)),
    }
}

fn num_unary(op: Op, args: Vec<Value>, f: impl FnOnce(Ratio) -> Ratio) -> Result<Value> {
    unary(op, args, |v| numeric(op, &v).and_then(|r| num(op, &f(r))))
}

fn num_binary(op: Op, args: Vec<Value>, f: impl FnOnce(Ratio, Ratio) -> Result<Ratio>) -> Result<Value> {
    binary(op, args, |a, b| {
        let x = numeric(op, &a)?;
        let y = numeric(op, &b)?;
        f(x, y).and_then(|r| num(op, &r))
    })
}

fn type_error<A>(op: Op, reason: TypeReason) -> Result<A> {
    Err(JlvmError::type_error(op, reason))
}

/// An argument of none of the `expected` kinds.
fn mismatch<A>(op: Op, expected: &'static [ValueKind], actual: &Value) -> Result<A> {
    Err(JlvmError::expected(op, Role::Argument, expected, actual))
}

fn division_by_zero(op: Op) -> JlvmError {
    JlvmError::arithmetic(op, ArithmeticReason::DivisionByZero)
}

fn str(op: Op, v: Value) -> Result<Text> {
    match v {
        Value::Text(s) => Ok(s),
        other => mismatch(op, &[ValueKind::Text], &other),
    }
}

fn str_ref(op: Op, v: &Value) -> Result<&str> {
    match v {
        Value::Text(s) => Ok(s.as_str()),
        other => mismatch(op, &[ValueKind::Text], other),
    }
}

fn arr(op: Op, v: Value) -> Result<Vec<Value>> {
    match v {
        Value::Array(a) => Ok(a.into_items()),
        other => mismatch(op, &[ValueKind::Array], &other),
    }
}

fn arr_ref(op: Op, v: &Value) -> Result<&[Value]> {
    match v {
        Value::Array(a) => Ok(a.items()),
        other => mismatch(op, &[ValueKind::Array], other),
    }
}

fn obj(op: Op, v: &Value) -> Result<&dilf4s_core::Map> {
    match v {
        Value::Map(m) => Ok(m),
        other => mismatch(op, &[ValueKind::Map], other),
    }
}

fn record(op: Op, v: Value) -> Result<dilf4s_core::Map> {
    match v {
        Value::Map(m) => Ok(m),
        other => mismatch(op, &[ValueKind::Map], &other),
    }
}

/// `set`'s and `unset`'s key: an argument of the operation (`PureOps.key`), not a lookup's key.
fn text_key(op: Op, v: Value) -> Result<Text> {
    match v {
        Value::Text(s) => Ok(s),
        other => mismatch(op, &[ValueKind::Text], &other),
    }
}

fn raw_bytes(op: Op, v: Value) -> Result<Arc<[u8]>> {
    match v {
        Value::Bytes(b) => Ok(b),
        other => mismatch(op, &[ValueKind::Bytes], &other),
    }
}

/// An integer index; out-of-range values saturate, since every use clamps to a collection size anyway.
fn index(op: Op, v: &Value) -> Result<i64> {
    match v {
        Value::Int(i) => Ok(i.to_i64().unwrap_or(if i.is_negative() { i64::MIN } else { i64::MAX })),
        other => mismatch(op, &[ValueKind::Int], other),
    }
}

fn spread_all(vs: Vec<Value>) -> Vec<Value> {
    let mut out = Vec::with_capacity(vs.len());
    for v in vs {
        match v {
            Value::Array(a) => out.extend(a.into_items()),
            other => out.push(other),
        }
    }
    out
}

/// JavaScript `slice` bounds: a negative index counts from the end; the result is clamped to `[0, n]`.
fn bound(i: i64, n: usize) -> usize {
    let len = i64::try_from(n).unwrap_or(i64::MAX);
    let at = if i < 0 { len.saturating_add(i).max(0) } else { i.min(len) };
    usize::try_from(at).unwrap_or(0)
}

// ---- comparison and arithmetic

/// `<` and `<=` also take three arguments, meaning "between".
fn ordering(op: Op, args: &[Value], holds: fn(Ordering) -> bool, between: bool) -> Result<Value> {
    match args {
        [a, b] => compare(op, a, b).map(|c| Value::Bool(holds(c))),
        [a, b, c] if between => {
            // cheap checks first: both pairs' kinds and widths before either comparison
            comparable(op, a, b)?;
            comparable(op, b, c)?;
            let x = compare(op, a, b)?;
            let y = compare(op, b, c)?;
            Ok(Value::Bool(holds(x) && holds(y)))
        }
        _ => {
            let expected = if between { ArgumentCount::Between(2, 3) } else { ArgumentCount::Exactly(2) };
            Err(JlvmError::arity(op, expected, args.len()))
        }
    }
}

/// `min` or `max`: the argument `keep` chooses, returned as it is. It is already a canonical number, so it is not
/// converted back from a ratio (which would reduce a rational again, through a gcd).
fn fold(op: Op, args: &[Value], keep: impl Fn(&Ratio, &Ratio) -> bool) -> Result<Value> {
    let rs = args.iter().map(|v| numeric(op, v)).collect::<Result<Vec<_>>>()?;
    let chosen = rs
        .iter()
        .enumerate()
        .reduce(|a, b| if keep(a.1, b.1) { a } else { b })
        .ok_or_else(|| JlvmError::arity(op, ArgumentCount::AtLeast(1), args.len()))?;
    args.get(chosen.0).cloned().ok_or_else(|| JlvmError::arity(op, ArgumentCount::AtLeast(1), args.len()))
}

/// The operands of `+` or `*`, each within the number bound.
pub(crate) fn operands(op: Op, args: &[Value]) -> Result<Vec<Ratio>> {
    args.iter().map(|v| numeric(op, v)).collect()
}

/// `+` or `*` of no operands.
pub(crate) fn identity(op: Op) -> Value {
    if op == Op::Mul { values::count(1) } else { values::count(0) }
}

/// One step of `+` or `*`: every intermediate is checked, so a fold never builds a number past the bound.
pub(crate) fn combine(op: Op, acc: &Ratio, x: &Ratio) -> Result<Ratio> {
    let r = if op == Op::Mul { acc.mul(x) } else { acc.add(x) };
    num(op, &r).map(|_| r)
}

/// `+` and `*` uncharged, from their identities (the machine folds them in charged steps instead).
fn total(op: Op, args: &[Value]) -> Result<Value> {
    let start = if op == Op::Mul { Ratio::one() } else { Ratio::zero() };
    let r = operands(op, args)?.iter().try_fold(start, |acc, x| combine(op, &acc, x))?;
    num(op, &r)
}

fn subtract(op: Op, args: &[Value]) -> Result<Value> {
    let rs = args.iter().map(|v| numeric(op, v)).collect::<Result<Vec<_>>>()?;
    match rs.as_slice() {
        [a] => num(op, &a.neg()),
        [a, b] => num(op, &a.sub(b)),
        other => Err(JlvmError::arity(op, ArgumentCount::Between(1, 2), other.len())),
    }
}

/// An integer exponent in `-999..999`; the result's size is checked before it is computed.
fn power(op: Op, base: &Ratio, exponent: &Ratio) -> Result<Ratio> {
    let e = exponent
        .is_integer()
        .then(|| exponent.numerator().to_i64())
        .flatten()
        .filter(|e| e.unsigned_abs() <= MAX_EXPONENT)
        .ok_or_else(|| JlvmError::arithmetic(op, ArithmeticReason::ExponentRange(MAX_EXPONENT)))?;
    let bits = bit_length(base.numerator()).max(bit_length(base.denominator())).saturating_mul(e.unsigned_abs());
    if bits > MAX_NUMBER_BITS {
        return Err(JlvmError::limit(LimitReason::NumberBits { op, max: MAX_NUMBER_BITS }));
    }
    base.pow(e).ok_or_else(|| division_by_zero(op))
}

// ---- text

/// A piece's kind and, when it is a number, its bound: checked for every piece of `cat` or `join` before any is rendered
/// (cheap checks first, conformance.md section 5), so a later piece's kind or size is refused before an earlier number's
/// decimal is written.
fn renderable(op: Op, v: &Value) -> Result<()> {
    match v {
        Value::Text(_) | Value::Null | Value::Bool(_) => Ok(()),
        Value::Int(_) | Value::Rational(_) => within(op, v),
        other => type_error(op, TypeReason::TextRendering(kind_of(other))),
    }
}

/// A piece of `cat` or `join`, with its UTF-8 length: a string (shared, not copied), a number (exact decimal, paid for
/// by the rendering charge) or a boolean; null is empty. Every piece is [`renderable`] first.
fn piece(op: Op, v: Value) -> Result<(Text, u64)> {
    let rendered = |s: String| {
        let n = n_args(s.len());
        (Text::from(s), n)
    };
    match v {
        Value::Text(s) => {
            let n = n_args(s.len());
            Ok((s, n))
        }
        Value::Null => Ok(rendered(String::new())),
        Value::Bool(b) => Ok(rendered(String::from(if b { "true" } else { "false" }))),
        Value::Int(_) => Ok(rendered(integer(op, &v)?.to_string())),
        Value::Rational(ref q) => {
            // bounded as every numeric operand is
            numeric(op, &v)?;
            // the exact decimal text, when it terminates (and is within JSON's bounds, which a JLVM number always is)
            let s = decimal(q).map_err(|cause| {
                let reason = ArithmeticReason::NonTerminatingDecimal {
                    // by sign and magnitude's bit length (conformance.md section 8); the denominator is positive
                    negative: q.numerator().sign() == Sign::Minus,
                    numerator_bits: q.numerator().bits(),
                    denominator_bits: q.denominator().bits(),
                    cause,
                };
                JlvmError::arithmetic(op, reason)
            })?;
            Ok(rendered(s))
        }
        other => type_error(op, TypeReason::TextRendering(kind_of(&other))),
    }
}

/// The weight of the text `pieces` make with `separators` more bytes, saturating.
fn projected(pieces: &[(Text, u64)], separators: u64) -> u64 {
    pieces.iter().fold(1u64, |n, p| n.saturating_add(p.1)).saturating_add(separators)
}

/// The text of `pieces` joined by `separator`, once its weight `projected` has been checked: the only copy.
fn concatenated(pieces: &[(Text, u64)], separator: &str, projected: u64) -> String {
    let mut out = String::with_capacity(usize::try_from(projected).unwrap_or(0));
    for (i, (p, _)) in pieces.iter().enumerate() {
        if i > 0 {
            out.push_str(separator);
        }
        out.push_str(p);
    }
    out
}

/// A text result's weight, checked before the text is built.
fn fits(op: Op, weight: u64) -> Result<()> {
    if weight <= MAX_WEIGHT {
        Ok(())
    } else {
        Err(JlvmError::limit(LimitReason::ValueWeight { at: op.into(), max: MAX_WEIGHT }))
    }
}

/// The values `cat` or `join` renders as decimal text: their numbers, priced before rendering.
pub(crate) fn rendered(op: Op, args: &[Value]) -> Vec<&Value> {
    fn numbers(vs: &[Value]) -> Vec<&Value> {
        vs.iter().filter(|v| values::is_number(v)).collect()
    }
    match (op, args) {
        (Op::Cat, _)
            if !args.is_empty()
                && (args.iter().all(|v| matches!(v, Value::Array(_)))
                    || args.iter().all(|v| matches!(v, Value::Bytes(_)))) =>
        {
            Vec::new()
        }
        (Op::Cat, _) => numbers(args),
        (Op::Join, [Value::Array(vs), _]) => numbers(vs.items()),
        _ => Vec::new(),
    }
}

/// Concatenates text; when every argument is an array, or every one is bytes, concatenates those instead.
fn cat(op: Op, args: Vec<Value>) -> Result<Value> {
    if !args.is_empty() && args.iter().all(|v| matches!(v, Value::Array(_))) {
        return values::array(op, spread_all(args));
    }
    if !args.is_empty() && args.iter().all(|v| matches!(v, Value::Bytes(_))) {
        // the size charge paid for every byte; the result's weight, its length and one, is checked before the copy, as
        // the text below and the reference's are, so the copy is bounded by the weight limit, not the gas limit
        let weight = args.iter().fold(1u64, |n, v| match v {
            Value::Bytes(b) => n.saturating_add(n_args(b.len())),
            _ => n,
        });
        fits(op, weight)?;
        let mut out = Vec::with_capacity(usize::try_from(weight.saturating_sub(1)).unwrap_or(0));
        for v in &args {
            if let Value::Bytes(b) = v {
                out.extend_from_slice(b);
            }
        }
        return bounded(op, Value::bytes(out));
    }
    args.iter().try_for_each(|v| renderable(op, v))?;
    let pieces = args.into_iter().map(|v| piece(op, v)).collect::<Result<Vec<_>>>()?;
    let weight = projected(&pieces, 0);
    fits(op, weight)?;
    text(op, concatenated(&pieces, "", weight))
}

/// `[text, start]` or `[text, start, length]`, counted in code points; a negative length drops from the end.
fn substr(op: Op, args: &[Value]) -> Result<Value> {
    match args {
        [s, start, rest @ ..] if rest.len() <= 1 => {
            let t = str_ref(op, s)?;
            let i = index(op, start)?;
            let len = rest.first().map(|l| index(op, l)).transpose()?;
            let n = t.chars().count();
            let from = bound(i, n);
            let to = len.map_or(n, |l| {
                if l < 0 {
                    bound(l, n)
                } else {
                    let room = n.saturating_sub(from);
                    from.saturating_add(usize::try_from(l).unwrap_or(usize::MAX).min(room))
                }
            });
            let taken = to.max(from).saturating_sub(from);
            text(op, t.chars().skip(from).take(taken).collect())
        }
        _ => Err(JlvmError::arity(op, ArgumentCount::Between(2, 3), args.len())),
    }
}

/// Null on either side means "not present" and gives `false`.
fn affix(op: Op, args: &[Value]) -> Result<Value> {
    match args {
        [Value::Null, _] | [Value::Text(_), Value::Null] => Ok(Value::Bool(false)),
        [s, p] => {
            let a = str_ref(op, s)?;
            let b = str_ref(op, p)?;
            Ok(Value::Bool(if op == Op::StartsWith { a.starts_with(b) } else { a.ends_with(b) }))
        }
        _ => Err(JlvmError::arity(op, ArgumentCount::Exactly(2), args.len())),
    }
}

/// A `join` whose pieces are rendered and whose result fits: what remains is to pay for the separators and build it.
pub(crate) struct Joining {
    pieces: Vec<(Text, u64)>,
    separator: Text,
}

impl Joining {
    /// The separator bytes the result will copy.
    pub(crate) fn separator_bytes(&self) -> u64 {
        let n = n_args(self.pieces.len());
        if n == 0 { 0 } else { n_args(self.separator.len()).saturating_mul(n.saturating_sub(1)) }
    }
}

/// Validates and renders a `join`'s pieces, and rejects a result past the weight bound, without building it.
pub(crate) fn joining(args: Vec<Value>) -> Result<Joining> {
    let op = Op::Join;
    let n = args.len();
    let Ok([a, sep]) = <[Value; 2]>::try_from(args) else {
        return Err(JlvmError::arity(op, ArgumentCount::Exactly(2), n));
    };
    // every kind and bound before the pieces are copied out or any is rendered
    let vs = arr_ref(op, &a)?;
    let separator = match sep {
        Value::Text(s) => s,
        other => return mismatch(op, &[ValueKind::Text], &other),
    };
    vs.iter().try_for_each(|v| renderable(op, v))?;
    let pieces = vs.iter().map(|v| piece(op, v.clone())).collect::<Result<Vec<_>>>()?;
    let j = Joining { pieces, separator };
    fits(op, projected(&j.pieces, j.separator_bytes()))?;
    Ok(j)
}

/// Builds a checked `join`.
pub(crate) fn joined(j: &Joining) -> Result<Value> {
    let weight = projected(&j.pieces, j.separator_bytes());
    text(Op::Join, concatenated(&j.pieces, &j.separator, weight))
}

fn split(op: Op, args: Vec<Value>) -> Result<Value> {
    binary(op, args, |a, b| {
        let t = str(op, a)?;
        let s = str(op, b)?;
        if s.is_empty() {
            return Err(JlvmError::domain(op, DomainReason::EmptySeparator));
        }
        let parts = t.split(s.as_str()).map(|p| text(op, String::from(p))).collect::<Result<Vec<_>>>()?;
        values::array(op, parts)
    })
}

/// Code points of a string, elements of an array, bytes of a byte string, entries of an object.
fn length(op: Op, v: &Value) -> Result<Value> {
    match v {
        Value::Text(s) => Ok(count_usize(s.chars().count())),
        Value::Array(a) => Ok(count_usize(a.items().len())),
        Value::Bytes(b) => Ok(count_usize(b.len())),
        Value::Map(m) => Ok(count_usize(m.len())),
        other => type_error(op, TypeReason::Length(kind_of(other))),
    }
}

// ---- collections

/// Objects merge left to right (last wins); otherwise arrays are concatenated and other values appended.
fn merge(op: Op, args: Vec<Value>) -> Result<Value> {
    if args.iter().all(|v| matches!(v, Value::Map(_))) {
        // the first map as it is, then each later entry set over it (last wins) in O(log n), sharing the rest
        let limit = |cause| JlvmError::limit(LimitReason::Canonical { at: op.into(), cause });
        let merged = args
            .into_iter()
            .try_fold(None::<dilf4s_core::Map>, |merged, v| match (merged, v) {
                (None, Value::Map(m)) => Ok(Some(m)),
                (Some(acc), Value::Map(m)) => {
                    m.entries().try_fold(acc, |acc, (k, x)| acc.updated(k.clone(), x.clone())).map(Some)
                }
                (merged, _) => Ok(merged),
            })
            .map_err(limit)?;
        let v = match merged {
            Some(m) => Value::Map(m),
            None => Value::map(Vec::new()).map_err(limit)?,
        };
        bounded(op, v)
    } else {
        values::array(op, spread_all(args))
    }
}

/// Substring, byte substring, or array membership; a null needle is never present.
fn contains(op: Op, needle: &Value, haystack: &Value) -> Result<Value> {
    match (needle, haystack) {
        (Value::Null, _) => Ok(Value::Bool(false)),
        (Value::Text(n), Value::Text(h)) => Ok(Value::Bool(values::contains_slice(h.as_bytes(), n.as_bytes()))),
        (Value::Bytes(n), Value::Bytes(h)) => Ok(Value::Bool(values::contains_slice(h, n))),
        (n, Value::Array(vs)) => Ok(Value::Bool(vs.items().contains(n))),
        (n, h) => type_error(op, TypeReason::Membership { needle: kind_of(n), haystack: kind_of(h) }),
    }
}

/// Whether every element of the first array is in the second; null is the empty set.
fn subset(op: Op, sub: &Value, sup: &Value) -> Result<Value> {
    match (sub, sup) {
        (Value::Null, _) => Ok(Value::Bool(true)),
        (Value::Array(_), Value::Null) => Ok(Value::Bool(false)),
        (a, b) => {
            let xs = arr_ref(op, a)?;
            let ys = arr_ref(op, b)?;
            values::dedup_bounded(op, xs)?;
            values::dedup_bounded(op, ys)?;
            values::subset(op, xs, ys).map(Value::Bool)
        }
    }
}

/// `[array, start]` or `[array, start, end]`, with JavaScript bounds.
fn slice(op: Op, args: &[Value]) -> Result<Value> {
    let n = args.len();
    if !(2..=3).contains(&n) {
        return Err(JlvmError::arity(op, ArgumentCount::Between(2, 3), n));
    }
    let (a, s, e) = (args.first().unwrap_or(&Value::Null), args.get(1).unwrap_or(&Value::Null), args.get(2));
    // cheap checks first: the array's kind and the indices' kinds before any element is copied, and then only the slice
    let vs = arr_ref(op, a)?;
    let from = index(op, s)?;
    let to = e.map(|e| index(op, e)).transpose()?;
    let i = bound(from, vs.len());
    let j = to.map_or(vs.len(), |t| bound(t, vs.len())).max(i);
    values::array(op, vs.get(i..j).map(<[Value]>::to_vec).unwrap_or_default())
}

// ---- objects

/// Keys, values or `[key, value]` pairs in code-point key order; null gives null.
fn listing(op: Op, args: Vec<Value>) -> Result<Value> {
    unary(op, args, |v| {
        if v == Value::Null {
            return Ok(Value::Null);
        }
        let m = record(op, v)?;
        // the map keeps canonical order (shorter keys first); these list in code-point order, the order of UTF-8
        // bytes, derived from it in time linear in the map's weight. Keys and values are shared, not copied
        let entries = m.code_point_entries();
        let key = |k: &Text| bounded(op, Value::Text(k.clone()));
        match op {
            Op::Keys => {
                let ks = entries.into_iter().map(|(k, _)| key(k)).collect::<Result<Vec<_>>>()?;
                values::array(op, ks)
            }
            Op::Values => values::array(op, entries.into_iter().map(|(_, x)| x.clone()).collect()),
            _ => {
                let pairs = entries
                    .into_iter()
                    .map(|(k, x)| key(k).and_then(|t| values::array(op, alloc::vec![t, x.clone()])))
                    .collect::<Result<Vec<_>>>()?;
                values::array(op, pairs)
            }
        }
    })
}

fn get(op: Op, args: &[Value]) -> Result<Value> {
    match args {
        [m, k, rest @ ..] if rest.len() <= 1 => {
            let o = obj(op, m)?;
            let key = str_ref(op, k)?;
            Ok(o.get(key).or_else(|| rest.first()).cloned().unwrap_or(Value::Null))
        }
        _ => Err(JlvmError::arity(op, ArgumentCount::Between(2, 3), args.len())),
    }
}

/// Setting a key to null removes it: canonical maps never hold nulls.
fn set(op: Op, args: Vec<Value>) -> Result<Value> {
    let n = args.len();
    let Ok([m, k, v]) = <[Value; 3]>::try_from(args) else {
        return Err(JlvmError::arity(op, ArgumentCount::Exactly(3), n));
    };
    let o = record(op, m)?;
    let key = text_key(op, k)?;
    // O(log n), sharing every untouched subtree; a null value removes the key
    let updated =
        o.updated(key, v).map_err(|cause| JlvmError::limit(LimitReason::Canonical { at: op.into(), cause }))?;
    bounded(op, Value::Map(updated))
}

// ---- bytes

/// Bytes, or text of the form `0x` + lowercase hex.
fn hex_bytes(op: Op, v: Value) -> Result<Arc<[u8]>> {
    match v {
        Value::Bytes(b) => Ok(b),
        Value::Text(s) => {
            values::hex_bytes(&s).map(Arc::from).ok_or_else(|| JlvmError::domain(op, DomainReason::InvalidHex))
        }
        other => mismatch(op, &[ValueKind::Bytes, ValueKind::Text], &other),
    }
}

/// Hashes bytes, or the UTF-8 encoding of a string.
fn digest(op: Op, h: HashAlgorithm, v: &Value) -> Result<Value> {
    match v {
        Value::Bytes(b) => Ok(Value::bytes(h.digest(b))),
        Value::Text(s) => Ok(Value::bytes(h.digest(s.as_bytes()))),
        other => mismatch(op, &[ValueKind::Bytes, ValueKind::Text], other),
    }
}

/// A big-endian unsigned integer, within the number bound.
fn unsigned_int(op: Op, b: &[u8]) -> Result<Value> {
    let significant = b.iter().skip_while(|&&x| x == 0).count();
    if n_args(significant).saturating_mul(8) > MAX_NUMBER_BITS {
        return Err(values::too_large(op));
    }
    values::int(op, BigInt::from_bytes_be(Sign::Plus, b))
}

/// Big-endian and unsigned: minimal (`0` is empty), or left-padded to a fixed width.
fn int_to_bytes(op: Op, args: &[Value]) -> Result<Value> {
    fn unsigned(op: Op, v: &Value) -> Result<&BigInt> {
        let i = integer(op, v)?;
        if i.is_negative() { Err(JlvmError::domain(op, DomainReason::NegativeInteger)) } else { Ok(i) }
    }
    let magnitude = |i: &BigInt| if i.is_zero() { Vec::new() } else { i.to_bytes_be().1 };
    let width = |v: &Value| {
        let n = integer(op, v)?;
        n.to_u64()
            .filter(|w| *w <= MAX_INT_BYTES)
            .ok_or_else(|| JlvmError::domain(op, DomainReason::IntegerWidth(MAX_INT_BYTES)))
    };
    match args {
        [i] => unsigned(op, i).map(|i| Value::bytes(magnitude(i))),
        [i, n] => {
            // cheap checks first: the integer's kind and sign, the width's kind and range, and the fit (from the bit
            // length) before the integer is converted
            let i = unsigned(op, i)?;
            let w = width(n)?;
            let size = i.bits().div_ceil(8);
            if size > w {
                return Err(JlvmError::domain(op, DomainReason::IntegerDoesNotFit(w)));
            }
            let pad = usize::try_from(w.saturating_sub(size)).unwrap_or(0);
            let mut out = alloc::vec![0u8; pad];
            out.extend(magnitude(i));
            Ok(Value::bytes(out))
        }
        _ => Err(JlvmError::arity(op, ArgumentCount::Between(1, 2), args.len())),
    }
}
