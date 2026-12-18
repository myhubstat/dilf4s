//! Value-level semantics shared by every operation (`Values.scala`): truthiness, numbers, weight, bounds, paths,
//! ordering, text and deduplication.

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::cmp::Ordering;

use dilf4s_core::value::Text;
use dilf4s_core::{BigInt, CanonicalError, Value, cbor};
use num_traits::{Signed, Zero};

use crate::error::{
    Construct, JlvmError, LimitReason, MalformedReason, NUMBER, Raise, Role, TypeReason, ValueKind, kind_of,
};
use crate::op::Op;
use crate::ratio::Ratio;

/// The largest number, in bits of the numerator and of the denominator.
pub const MAX_NUMBER_BITS: u64 = dilf4s_core::generated::limits::JLVM_MAX_NUMBER_BITS;

/// The largest weight an operation may produce.
pub const MAX_WEIGHT: u64 = dilf4s_core::generated::limits::JLVM_MAX_VALUE_WEIGHT;

/// The most elements `unique` reads, and `intersect` reads in each of its arrays: the bound their per-element rates are
/// priced to cover (jlvm.md section 2).
pub const MAX_DEDUP_ELEMENTS: u64 = dilf4s_core::generated::limits::JLVM_MAX_DEDUP_ELEMENTS;

/// Keys and path segments count once more per block of this many UTF-16 units.
pub const KEY_BLOCK: u64 = 32;

/// A map search (`gas::Search`) pays once more per this many UTF-16 units of its key, at each level.
pub const SEARCH_BLOCK: u64 = 128;

static NULL: Value = Value::Null;

/// Java's `BigInteger.bitLength`: the bits of the minimal two's-complement form, without the sign bit. For a negative
/// `n` that is the bit length of `-n - 1`, so `-2^k` has `k` bits and `2^k` has `k + 1`. Without allocating; it
/// scans the magnitude's limbs for a power of two, so it is only for numbers this crate computed from bounded operands.
/// A value's own numbers carry their bit lengths, cached (`Int::bit_length`).
pub(crate) fn bit_length(n: &BigInt) -> u64 {
    let bits = n.bits();
    let negative_power_of_two = n.is_negative() && n.magnitude().trailing_zeros() == Some(bits.saturating_sub(1));
    if negative_power_of_two { bits.saturating_sub(1) } else { bits }
}

/// A value's number's bit lengths (numerator, denominator), cached: O(1) whatever its size.
fn bit_lengths(v: &Value) -> Option<(u64, u64)> {
    match v {
        Value::Int(i) => Some((i.bit_length(), 1)),
        Value::Rational(r) => Some((r.numerator_bit_length(), r.denominator_bit_length())),
        _ => None,
    }
}

/// The length of `s` in UTF-16 code units (the reference's `String.length`).
/// Every UTF-8 lead byte starts one code point, one UTF-16 unit, and a 4-byte lead (`0xF0` and above) one more.
pub fn utf16_len(s: &str) -> u64 {
    // ASCII, the common case for keys and path segments: one unit per byte
    if s.is_ascii() {
        return usize_u64(s.len());
    }
    let units = s.chars().count();
    let pairs = s.bytes().filter(|&b| b >= 0xf0).count();
    usize_u64(units).saturating_add(usize_u64(pairs))
}

fn usize_u64(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

/// `JsonLogic` truthiness: null, false, 0, "", empty bytes, [] and {} are falsy.
pub fn truthy(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Int(i) => !i.is_zero(),
        Value::Rational(_) => true,
        Value::Text(s) => !s.is_empty(),
        Value::Bytes(b) => !b.is_empty(),
        Value::Array(a) => !a.items().is_empty(),
        Value::Map(m) => !m.is_empty(),
    }
}

/// The kind name `typeof` reports. There is one number kind.
pub const fn kind(v: &Value) -> &'static str {
    match v {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Int(_) | Value::Rational(_) => "number",
        Value::Text(_) => "string",
        Value::Bytes(_) => "bytes",
        Value::Array(_) => "array",
        Value::Map(_) => "object",
    }
}

pub(crate) fn is_number(v: &Value) -> bool {
    matches!(v, Value::Int(_) | Value::Rational(_))
}

fn fits(r: &Ratio) -> bool {
    bit_length(r.numerator()) <= MAX_NUMBER_BITS && bit_length(r.denominator()) <= MAX_NUMBER_BITS
}

pub(crate) fn too_large(op: Op) -> JlvmError {
    JlvmError::limit(LimitReason::NumberBits { op, max: MAX_NUMBER_BITS })
}

/// A number operand, within [`MAX_NUMBER_BITS`].
/// The bound is checked on the borrowed number, before it is copied out: an operation charged by its base alone (`abs`,
/// `pow`) must not copy a huge input to find it too large.
pub(crate) fn numeric(op: Op, v: &Value) -> Result<Ratio, JlvmError> {
    within(op, v)?;
    Ratio::from_value(v).ok_or_else(|| too_large(op))
}

/// What [`numeric`] checks, on the borrowed number: that it is one, within [`MAX_NUMBER_BITS`].
pub(crate) fn within(op: Op, v: &Value) -> Result<(), JlvmError> {
    let (n, d) = bit_lengths(v).ok_or_else(|| JlvmError::expected(op, Role::Argument, NUMBER, v))?;
    if n <= MAX_NUMBER_BITS && d <= MAX_NUMBER_BITS { Ok(()) } else { Err(too_large(op)) }
}

/// An integer operand, within [`MAX_NUMBER_BITS`].
pub(crate) fn integer(op: Op, v: &Value) -> Result<&BigInt, JlvmError> {
    match v {
        Value::Int(i) if i.bit_length() <= MAX_NUMBER_BITS => Ok(i),
        Value::Int(_) => Err(too_large(op)),
        other => Err(JlvmError::expected(op, Role::Argument, &[ValueKind::Int], other)),
    }
}

/// A number result, within [`MAX_NUMBER_BITS`].
pub(crate) fn num(op: Op, r: &Ratio) -> Result<Value, JlvmError> {
    // within MAX_NUMBER_BITS, far inside the data model's MAX_INTEGER_BITS and MAX_RATIONAL_BITS: the constructor's
    // refusal is never reached, and would be the same Limit
    if fits(r) { r.to_value().map_err(|_| too_large(op)) } else { Err(too_large(op)) }
}

/// An integer result, within [`MAX_NUMBER_BITS`], as [`num`].
pub(crate) fn int(op: Op, i: BigInt) -> Result<Value, JlvmError> {
    if bit_length(&i) <= MAX_NUMBER_BITS { Value::integer(i).map_err(|_| too_large(op)) } else { Err(too_large(op)) }
}

/// A count or a length: always small.
pub(crate) fn count(n: u64) -> Value {
    Value::int(n)
}

pub(crate) fn count_usize(n: usize) -> Value {
    count(usize_u64(n))
}

/// `v`, if its weight is within [`MAX_WEIGHT`]. `place` names the construct: an operation, `array` or `object`.
pub(crate) fn bounded(place: impl Into<Construct>, v: Value) -> Result<Value, JlvmError> {
    // O(1): the weight is cached at construction, from the children's cached weights
    if v.weight() <= MAX_WEIGHT {
        Ok(v)
    } else {
        Err(JlvmError::limit(LimitReason::ValueWeight { at: place.into(), max: MAX_WEIGHT }))
    }
}

/// The refusal of `op`'s result over [`MAX_WEIGHT`] before it is built: [`bounded`]'s refusal, for `map`'s running bound.
pub(crate) fn over_weight(op: Op) -> JlvmError {
    JlvmError::limit(LimitReason::ValueWeight { at: op.into(), max: MAX_WEIGHT })
}

/// A text result. Rust text is always well-formed, so only the weight is checked.
pub(crate) fn text(op: Op, s: String) -> Result<Value, JlvmError> {
    bounded(op, Value::text(s))
}

/// An array result: depth, then weight.
pub(crate) fn array(place: impl Into<Construct>, vs: Vec<Value>) -> Result<Value, JlvmError> {
    let place = place.into();
    let v = Value::array(vs).map_err(|cause| JlvmError::limit(LimitReason::Canonical { at: place, cause }))?;
    bounded(place, v)
}

/// A map result: duplicate keys and depth, then weight. Null values are dropped.
pub(crate) fn map(place: impl Into<Construct>, entries: Vec<(String, Value)>) -> Result<Value, JlvmError> {
    let place = place.into();
    let v = Value::map(entries).map_err(|cause| JlvmError::limit(LimitReason::Canonical { at: place, cause }))?;
    bounded(place, v)
}

/// The value at `path`: an object segment is a key; an array segment is a decimal index without leading zeros.
/// Anything absent is null.
pub fn at<'v, S: AsRef<str>>(v: &'v Value, path: &[S]) -> &'v Value {
    let mut here = v;
    for seg in path {
        let next = match here {
            Value::Map(m) => m.get(seg.as_ref()),
            Value::Array(a) => index(seg.as_ref()).and_then(|i| a.items().get(i)),
            _ => None,
        };
        match next {
            Some(x) => here = x,
            None => return &NULL,
        }
    }
    here
}

/// `0|[1-9][0-9]{0,8}`, as an index.
fn index(seg: &str) -> Option<usize> {
    let b = seg.as_bytes();
    let well_formed = match b.split_first() {
        Some((b'0', rest)) => rest.is_empty(),
        Some((first, rest)) => (b'1'..=b'9').contains(first) && rest.len() <= 8 && rest.iter().all(u8::is_ascii_digit),
        None => false,
    };
    if well_formed { seg.parse().ok() } else { None }
}

/// Text compares by Unicode code point (the order of UTF-8 bytes); numbers numerically; anything else cannot be
/// ordered.
pub(crate) fn compare(op: Op, a: &Value, b: &Value) -> Result<Ordering, JlvmError> {
    comparable(op, a, b)?;
    match (a, b) {
        (Value::Text(x), Value::Text(y)) => Ok(x.as_str().cmp(y.as_str())),
        _ => Ok(numeric(op, a)?.cmp(&numeric(op, b)?)),
    }
}

/// What [`compare`] checks before it compares: both text, or both numbers within the bound, first then second.
pub(crate) fn comparable(op: Op, a: &Value, b: &Value) -> Result<(), JlvmError> {
    match (a, b) {
        (Value::Text(_), Value::Text(_)) => Ok(()),
        _ if is_number(a) && is_number(b) => {
            within(op, a)?;
            within(op, b)
        }
        _ => Err(JlvmError::type_error(op, TypeReason::Ordering(kind_of(a), kind_of(b)))),
    }
}

// ---- text

/// The Unicode `White_Space` property (PropList.txt), listed explicitly.
fn white_space(c: char) -> bool {
    matches!(
        u32::from(c),
        0x09..=0x0d
            | 0x20
            | 0x85
            | 0xa0
            | 0x1680
            | 0x2000..=0x200a
            | 0x2028
            | 0x2029
            | 0x202f
            | 0x205f
            | 0x3000
    )
}

/// Trims Unicode `White_Space` from both ends.
pub(crate) fn trim(s: &str) -> &str {
    s.trim_matches(white_space)
}

/// The bits of a number's decimal expansion, bounded from its size alone (`Values.renderedBits`); 0 for anything else.
pub(crate) fn rendered_bits(v: &Value) -> u64 {
    match v {
        Value::Int(i) => i.bit_length(),
        Value::Rational(r) => {
            r.numerator_bit_length().saturating_add(r.denominator_bit_length().saturating_mul(7).saturating_add(2) / 3)
        }
        _ => 0,
    }
}

/// A path segment's count: 1, plus one per [`KEY_BLOCK`] of its UTF-16 length.
pub(crate) fn segment_count(s: &str) -> u64 {
    (utf16_len(s) / KEY_BLOCK).saturating_add(1)
}

/// [`segment_count`] of shared text, from its cached UTF-16 length: O(1).
pub(crate) fn text_segment_count(t: &Text) -> u64 {
    (t.utf16_len() / KEY_BLOCK).saturating_add(1)
}

/// A computed path's segment: text as [`text_segment_count`] (O(1)), anything else (an index) as one.
pub(crate) fn path_segments(v: &Value) -> u64 {
    match v {
        Value::Text(t) => text_segment_count(t),
        _ => 1,
    }
}

/// Top-level size: entries of arrays and maps, 1 for anything else.
pub(crate) fn elements(v: &Value) -> u64 {
    match v {
        Value::Array(a) => usize_u64(a.items().len()),
        Value::Map(m) => usize_u64(m.len()),
        _ => 1,
    }
}

/// Whether `needle` occurs in `haystack`: Knuth-Morris-Pratt, linear in both lengths.
pub(crate) fn contains_slice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    // failure[i]: the length of the longest proper prefix of needle[..=i] that is also its suffix
    let mut failure: Vec<usize> = Vec::with_capacity(needle.len());
    failure.push(0);
    let mut k = 0usize;
    for &c in needle.iter().skip(1) {
        while k > 0 && needle.get(k) != Some(&c) {
            k = failure.get(k.saturating_sub(1)).copied().unwrap_or(0);
        }
        if needle.get(k) == Some(&c) {
            k = k.saturating_add(1);
        }
        failure.push(k);
    }
    let mut k = 0usize;
    for &c in haystack {
        while k > 0 && needle.get(k) != Some(&c) {
            k = failure.get(k.saturating_sub(1)).copied().unwrap_or(0);
        }
        if needle.get(k) == Some(&c) {
            k = k.saturating_add(1);
            if k == needle.len() {
                return true;
            }
        }
    }
    false
}

// ---- typed byte keys for deduplicating

/// An upper bound on a canonical encoding's bytes per unit of the value's weight: a head is at most 9 bytes for a node
/// of weight at least 1, a text or byte string adds its length (which its weight counts), and a number of `l` whole
/// limbs takes at most `8 (l + 1)` bytes and a tag besides, for weight at least `1 + l`.
const ENCODING_PER_WEIGHT: u64 = cbor::ENCODING_PER_WEIGHT;

/// The longest sort key encoded: the encoding ceiling every SDK applies (`cbor::MAX_ENCODED_BYTES`, 2^31 - 9 bytes). A
/// longer key is a `Limit` on every backend (docs/specs/jlvm.md section 7), never an allocation.
const MAX_KEY_BYTES: u64 = dilf4s_core::generated::limits::CANONICAL_MAX_ENCODED_BYTES;

struct EqualityKey<'v> {
    rank: u8,
    value: &'v Value,
    encoding: Vec<u8>,
}

impl<'v> EqualityKey<'v> {
    /// A collection's encoding is budgeted by its weight, which the operation has paid for: no encoding is longer than
    /// [`ENCODING_PER_WEIGHT`] bytes per unit of weight, so that budget only bounds the walk locally and is never hit.
    /// It is capped at [`MAX_KEY_BYTES`], as the reference caps it: a value heavier than the cap is refused from its
    /// weight, before anything is written.
    fn of(op: Op, value: &'v Value) -> Result<Self, JlvmError> {
        let encoded = |v: &Value| {
            let budget = v.weight().saturating_mul(ENCODING_PER_WEIGHT).min(MAX_KEY_BYTES);
            cbor::encode_within(v, usize::try_from(budget).unwrap_or(usize::MAX))
                .map_err(|cause| JlvmError::limit(LimitReason::ValueEncoding { op, cause }))
        };
        let (rank, encoding) = match value {
            Value::Null => (0, Vec::new()),
            Value::Bool(_) => (1, Vec::new()),
            Value::Int(_) => (2, encoded(value)?),
            Value::Rational(_) => (3, encoded(value)?),
            Value::Text(_) => (4, Vec::new()),
            // a byte string is its own key: one past the cap is refused as the encoder refuses a longer encoding, as the
            // reference refuses it
            Value::Bytes(b) if u64::try_from(b.len()).map_or(true, |n| n > MAX_KEY_BYTES) => {
                let cause = cbor::TooLarge { limit: usize::try_from(MAX_KEY_BYTES).unwrap_or(usize::MAX) };
                return Err(JlvmError::limit(LimitReason::ValueEncoding { op, cause }));
            }
            Value::Bytes(_) => (5, Vec::new()),
            Value::Array(_) => (6, encoded(value)?),
            Value::Map(_) => (7, encoded(value)?),
        };
        Ok(Self { rank, value, encoding })
    }
}

impl EqualityKey<'_> {
    fn payload(&self) -> &[u8] {
        match self.value {
            Value::Text(s) => s.as_bytes(),
            Value::Bytes(b) => b,
            _ => &self.encoding,
        }
    }

    fn payload_len(&self) -> usize {
        if matches!(self.value, Value::Bool(_)) { 1 } else { self.payload().len() }
    }
}

impl crate::radix::Key for EqualityKey<'_> {
    fn len(&self) -> usize {
        self.payload_len().saturating_add(9)
    }

    /// The payload, from byte 9 on: a boolean's byte is not stored, so it is read on its own.
    fn run(&self) -> (usize, &[u8]) {
        if matches!(self.value, Value::Bool(_)) { (crate::radix::Key::len(self), &[]) } else { (9, self.payload()) }
    }

    fn byte(&self, index: usize) -> u8 {
        if index < 8 {
            let length = u64::try_from(self.payload_len()).unwrap_or(u64::MAX);
            length.to_be_bytes().get(index).copied().unwrap_or(0)
        } else if index == 8 {
            self.rank
        } else if let Value::Bool(value) = self.value {
            u8::from(*value)
        } else {
            self.payload().get(index.saturating_sub(9)).copied().unwrap_or(0)
        }
    }
}

/// The index's own fault, never an input's: an evaluator fault of the operation.
fn invalid_radix(op: Op) -> impl Fn(crate::radix::InvalidIndex) -> JlvmError {
    move |e| JlvmError::malformed(MalformedReason::IndexFault(op, e))
}

/// `vs`, if it has at most [`MAX_DEDUP_ELEMENTS`] elements, read from its length alone: checked after the arguments'
/// kinds and before any element is keyed (`PureOps.dedupBounded`). A longer array is a `Limit`.
pub(crate) fn dedup_bounded(op: Op, vs: &[Value]) -> Result<(), JlvmError> {
    if vs.len() <= dilf4s_core::generated::limits::as_usize::JLVM_MAX_DEDUP_ELEMENTS {
        Ok(())
    } else {
        Err(JlvmError::limit(LimitReason::DedupElements { op, max: MAX_DEDUP_ELEMENTS }))
    }
}

/// First occurrences, in input order, with work linear in the typed keys' total length.
pub(crate) fn distinct(op: Op, vs: Vec<Value>) -> Result<Vec<Value>, JlvmError> {
    let keyed: Vec<EqualityKey<'_>> = vs.iter().map(|v| EqualityKey::of(op, v)).collect::<Result<_, _>>()?;
    let mut index = crate::radix::Index::new();
    let mut firsts = Vec::new();
    for key in &keyed {
        firsts.push(index.add(key).map_err(invalid_radix(op))?.0);
    }
    drop(index);
    drop(keyed);
    Ok(vs.into_iter().zip(firsts).filter_map(|(v, first)| first.then_some(v)).collect())
}

/// Builds all of `ys` before probing `xs`, stopping at its first absent value or refusal.
pub(crate) fn subset(op: Op, xs: &[Value], ys: &[Value]) -> Result<bool, JlvmError> {
    let keyed: Vec<EqualityKey<'_>> = ys.iter().map(|y| EqualityKey::of(op, y)).collect::<Result<_, _>>()?;
    let mut index = crate::radix::Index::new();
    for key in &keyed {
        index.add(key).map_err(invalid_radix(op))?;
    }
    for x in xs {
        let key = EqualityKey::of(op, x)?;
        if !index.contains(&key).map_err(invalid_radix(op))?.0 {
            return Ok(false);
        }
    }
    Ok(true)
}

// ---- the JSON surface's bytes

/// The bytes a string denotes in the JSON surface, if it is `0x` followed by an even number of lowercase hex digits.
pub(crate) fn hex_bytes(s: &str) -> Option<Vec<u8>> {
    let digits = s.strip_prefix("0x")?;
    let lower = digits.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    if lower && digits.len() % 2 == 0 { dilf4s_core::hex::decode(digits).ok() } else { None }
}

/// Every leaf of `v` through `f`, rebuilding the containers: an explicit stack, no recursion on the value. `f` keeps
/// nulls null and maps to scalars only, so every rebuilt container is as valid as the original; a container that is
/// not would be its constructor's refusal, never a stand-in.
pub(crate) fn map_leaves(v: Value, f: &impl Fn(Value) -> Value) -> Result<Value, CanonicalError> {
    enum Open {
        Array(Vec<Value>, alloc::vec::IntoIter<Value>),
        Map(Vec<(String, Value)>, String, alloc::vec::IntoIter<(String, Value)>),
    }
    let mut stack: Vec<Open> = Vec::new();
    // the value being delivered to the innermost open container
    let mut current = Some(v);
    loop {
        if let Some(v) = current.take() {
            match v {
                Value::Array(a) => {
                    stack.push(Open::Array(Vec::new(), a.into_items().into_iter()));
                }
                Value::Map(m) => {
                    stack.push(Open::Map(Vec::new(), String::new(), m.into_entries().into_iter()));
                }
                scalar => {
                    let done = f(scalar);
                    match stack.last_mut() {
                        Some(Open::Array(out, _)) => out.push(done),
                        Some(Open::Map(out, key, _)) => out.push((core::mem::take(key), done)),
                        None => return Ok(done),
                    }
                }
            }
        }
        // advance the innermost open container
        let next = match stack.last_mut() {
            Some(Open::Array(_, rest)) => rest.next(),
            Some(Open::Map(_, key, rest)) => rest.next().map(|(k, x)| {
                *key = k;
                x
            }),
            None => return Ok(Value::Null),
        };
        if next.is_some() {
            current = next;
            continue;
        }
        let built = match stack.pop() {
            Some(Open::Array(out, _)) => Value::array(out)?,
            Some(Open::Map(out, _, _)) => Value::map(out)?,
            None => return Ok(Value::Null),
        };
        match stack.last_mut() {
            Some(Open::Array(out, _)) => out.push(built),
            Some(Open::Map(out, key, _)) => out.push((core::mem::take(key), built)),
            None => return Ok(built),
        }
    }
}

/// Strings in `0x`-hex form become bytes, everywhere in the value (`JsonSurface.fromCanonicalJson`).
pub(crate) fn from_canonical_json(v: Value) -> Result<Value, CanonicalError> {
    map_leaves(v, &|x| match x {
        Value::Text(s) => hex_bytes(&s).map_or(Value::Text(s), Value::bytes),
        other => other,
    })
}

/// Integers that fit 64 bits, as text (`i.toLong.toString`), for a computed path's segments.
pub(crate) fn small_integer_text(i: &BigInt) -> Option<String> {
    i64::try_from(i).ok().map(|n| n.to_string())
}
