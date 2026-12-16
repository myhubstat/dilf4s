//! The canonical data model (docs/specs/canonical-encoding.md section 1).
//!
//! Every invariant is held by a type: [`Int`] is no wider than [`MAX_INTEGER_BITS`], [`Rational`] is reduced, never an
//! integer and no wider than [`MAX_RATIONAL_BITS`], [`Map`] has unique keys in
//! canonical order and no null values, and [`Array`] and [`Map`] never nest deeper than [`MAX_DEPTH`]. Their fields
//! are private, so every constructible [`Value`] has exactly one encoding and decodes back to itself.
//!
//! # Sharing
//!
//! Values are immutable and share structure: every variable-size payload sits behind an [`Arc`], so cloning a
//! [`Value`] is O(1) and allocation-free, and a value may occur many times inside another without being copied. Each
//! value's [`weight`](Value::weight) and [`depth`](Value::depth) are computed once, at construction, from its children's
//! cached ones, so reading either is O(1). A [`Map`] is a persistent tree: an update is O(log n) and shares the rest.
//! There is no interior mutability: once built, a value never changes.
//!
//! Sharing makes a value's logical size independent of its memory: `[x, x]` nested `k` deep holds `2^k` leaves in
//! `O(k)` allocations, and its weight (the logical, unshared measure) is about `2^k`. So:
//! - anything that expands a value ([`crate::cbor::encode`], [`crate::json::render_within`], hashing, commitments, decoding
//!   into typed models) costs O(weight), not O(memory): bound the weight of a value not known to be small first, or
//!   use the budgeted [`crate::cbor::encode_within`] and [`crate::cbor::encoded_len_within`];
//! - equality never compares a pair of parts of weight 2^16 or more twice: it records such pairs once proven equal and
//!   skips them when they recur, so it costs at most a walk of the expanded values, and a DAG at most O(2^16) per
//!   element of each distinct such pair, whatever its weight;
//! - [`fmt::Debug`] shows at most [`DEBUG_BUDGET`] units of weight and [`DEBUG_DEPTH`] levels, and elides the rest as `…`.
//!
//! Values decoded from bytes are trees, not shared, so their weight is bounded by their input: every canonical
//! encoding is at least as long as its value's weight (see [`crate::cbor::encode_within`]).
//!
//! Pointer identity is only ever a fast path for equality: equal pointers are equal values, and every other decision
//! is made on content.
//!
//! # Not for secrets
//!
//! A [`Value`] must never hold secret material. Its buffers are shared and freed by whichever clone drops last, so they
//! cannot be reliably zeroized; secret keys, nonces and seeds belong in dedicated types (as in `dilf4s-signing`).

use alloc::boxed::Box;
use alloc::collections::BTreeSet;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::borrow::Borrow;
use core::cmp::Ordering;
use core::fmt;
use core::ops::Deref;

use num_bigint::{BigInt, BigUint};
use num_integer::Integer;
use num_traits::{One, Signed, Zero};

use crate::error::CanonicalError;

mod code_points;
mod map;

use map::OpenEntries;
pub use map::{Entries, Map, MapShape};

/// The nesting limit for arrays and maps: a scalar has depth 0, an array or map one more than its deepest element.
///
/// No walk of a [`Value`] recurses on the native stack by its depth or size, so every one is safe on a small stack
/// (an SP1 guest's): [`PartialEq`], the CBOR encoder and decoder, and the JSON renderer and parser keep explicit
/// stacks of at most `MAX_DEPTH` (256) open containers; a map's entries come from an explicit stack of at most its
/// tree height (under 92, see [`Map`]); dropping releases parts from an explicit worklist; and [`fmt::Debug`], which
/// recurses through the formatter, stops at [`DEBUG_DEPTH`] levels.
pub const MAX_DEPTH: usize = crate::generated::limits::as_usize::CANONICAL_MAX_DEPTH;

/// The widest numerator or denominator a [`Rational`] has, in Java `bitLength` bits (docs/specs/canonical-encoding.md
/// section 1): the integer bound, [`MAX_INTEGER_BITS`], and far past every JLVM number (4096 bits). Checking lowest
/// terms takes a gcd, superlinear in its operands, so a decoder refuses a wider part
/// before any gcd: a rational's decoding then costs at most one gcd of two numbers this wide, about 4 KiB each, and
/// stays linear in its input. Every constructor refuses a wider rational too, so no value is built that no decoder
/// accepts.
pub const MAX_RATIONAL_BITS: u64 = crate::generated::limits::CANONICAL_MAX_RATIONAL_BITS;

/// The widest [`Int`], in Java `bitLength` bits (docs/specs/canonical-encoding.md section 1): the widest whose every
/// integer has at most 10,000 digits (`2^33219 < 10^10000`), so every integer renders as JSON; `8e9999` is an integer
/// and `9e9999` is not. Far past every JLVM number (4096 bits), and the width of a rational's parts too. [`Int::new`] refuses a
/// wider one, and a decoder refuses a wider bignum from its length, before it builds the integer: no value is built that
/// no decoder accepts, and none is so wide that what reads it (rendering, arithmetic, hashing) is unbounded.
pub const MAX_INTEGER_BITS: u64 = crate::generated::limits::CANONICAL_MAX_INTEGER_BITS;

/// The greatest [`Value::weight`]: weights saturate here (the Scala reference's `Long.MaxValue`), never wrap.
pub const MAX_WEIGHT: u64 = crate::generated::limits::CANONICAL_MAX_WEIGHT;

/// `a + b`, saturating at [`MAX_WEIGHT`].
pub(crate) const fn add_weight(a: u64, b: u64) -> u64 {
    let sum = a.saturating_add(b);
    if sum < MAX_WEIGHT { sum } else { MAX_WEIGHT }
}

/// An integer's weight, from its bit length: `1 + bits / 64` (see [`Value::weight`]).
pub(crate) const fn int_weight(bits: u64) -> u64 {
    add_weight(1, bits / 64)
}

/// A rational's weight, from its parts' bit lengths: `2 + n / 64 + d / 64` (see [`Value::weight`]).
pub(crate) const fn rational_weight(numerator_bits: u64, denominator_bits: u64) -> u64 {
    add_weight(add_weight(2, numerator_bits / 64), denominator_bits / 64)
}

/// One node plus `len` units (bytes of text or of a byte string).
pub(crate) fn sized_weight(len: usize) -> u64 {
    add_weight(1, u64::try_from(len).unwrap_or(MAX_WEIGHT))
}

/// The nodes of a null, a boolean, an integer, a text or a byte string: its weight without its payload, whatever its
/// width or length (see [`Value::nodes`]).
pub(crate) const SCALAR_NODES: u64 = 1;

/// The nodes of a rational: its numerator and its denominator, whatever their widths (see [`Value::nodes`]).
pub(crate) const RATIONAL_NODES: u64 = 2;

/// A number's bit length as a refusal names it (docs/specs/conformance.md section 8), beside its sign: its magnitude's,
/// `|n|`'s, so 0 has 0 bits, 1 and -1 have 1, and `2^k` and `-2^k` have `k + 1`. Never its digits. Not [`bit_length`]
/// (Java's), which the data model's width bounds and weights keep.
pub fn magnitude_bits(n: &BigInt) -> u64 {
    n.bits()
}

/// Java's `BigInteger.bitLength` (the Scala reference's): the bits of the minimal two's-complement form without its
/// sign bit, which for a negative `n` is the bit length of `|n| - 1`. That is one less than `|n|`'s exactly when `|n|`
/// is a power of two (`-2^63` has 63).
pub(crate) fn bit_length(n: &BigInt) -> u64 {
    let bits = n.bits();
    let negative_power_of_two = n.is_negative() && n.magnitude().trailing_zeros() == Some(bits.saturating_sub(1));
    if negative_power_of_two { bits.saturating_sub(1) } else { bits }
}

/// A canonical value.
///
/// Cloning is O(1), comparing never walks a pair of heavy parts twice, and formatting is budgeted: see the [module
/// documentation](self). No walk of it recurses by its depth or size (see [`MAX_DEPTH`]).
#[derive(Clone)]
pub enum Value {
    /// `null`.
    Null,
    /// `false` or `true`.
    Bool(bool),
    /// An integer within [`MAX_INTEGER_BITS`].
    Int(Int),
    /// A non-integer rational in lowest terms.
    Rational(Rational),
    /// Text: Unicode scalar values (Rust strings hold no surrogates).
    Text(Text),
    /// A byte string.
    Bytes(Arc<[u8]>),
    /// An array.
    Array(Array),
    /// A map with text keys.
    Map(Map),
}

// Shared values cross threads (and SP1 guests, which lower atomics): keep them `Send + Sync`.
const _: fn() = || {
    fn send_sync<T: Send + Sync>() {}
    send_sync::<Value>();
};

impl Value {
    /// Nesting depth: 0 for scalars, one more than the deepest element for arrays and maps (1 when empty). Cached.
    pub fn depth(&self) -> usize {
        match self {
            Self::Array(a) => a.depth,
            Self::Map(m) => m.depth(),
            _ => 0,
        }
    }

    /// A portable measure of the value's logical size, as the Scala reference's `CanonicalValue.weight`: one per node,
    /// plus the UTF-8 length of each text and map key, the length of each byte string, and the whole 64-bit limbs of
    /// each number (`bitLength / 64`, numerator and denominator). A shared sub-value counts every time it occurs, so
    /// the weight bounds the work of any full traversal; it saturates at [`MAX_WEIGHT`]. O(1): cached at construction.
    pub fn weight(&self) -> u64 {
        match self {
            Self::Null | Self::Bool(_) => 1,
            Self::Int(n) => n.weight(),
            Self::Rational(r) => r.0.weight,
            Self::Text(t) => sized_weight(t.len()),
            Self::Bytes(b) => sized_weight(b.len()),
            Self::Array(a) => a.weight,
            Self::Map(m) => m.weight(),
        }
    }

    /// The value's [`weight`](Value::weight) without its payload: one per null, boolean, integer, text and byte string,
    /// two per rational (its numerator and denominator), and one per array and map plus their elements', each map key
    /// one. So `weight - nodes` is the value's payload, the UTF-8 length of each text and map key, the length of each
    /// byte string and the whole 64-bit limbs of each number, whenever the weight has not saturated. A shared sub-value
    /// counts every time it occurs; the count saturates at [`MAX_WEIGHT`], as the weight does, and never exceeds the
    /// weight. O(1): cached at construction, in the same walk as the weight.
    pub fn nodes(&self) -> u64 {
        match self {
            Self::Null | Self::Bool(_) | Self::Text(_) | Self::Bytes(_) => SCALAR_NODES,
            Self::Int(n) => n.nodes(),
            Self::Rational(r) => r.nodes(),
            Self::Array(a) => a.nodes(),
            Self::Map(m) => m.nodes(),
        }
    }

    /// The integer `n`, of a primitive type: always within [`MAX_INTEGER_BITS`]. A [`BigInt`] goes through
    /// [`Value::integer`], which checks the width.
    pub fn int(n: impl Into<Int>) -> Self {
        Self::Int(n.into())
    }

    /// The integer `n`, or [`IntegerTooWide`] when it is wider than [`MAX_INTEGER_BITS`].
    pub fn integer(n: BigInt) -> Result<Self, IntegerTooWide> {
        Int::new(n).map(Self::Int)
    }

    /// The text `s`.
    pub fn text(s: impl Into<Text>) -> Self {
        Self::Text(s.into())
    }

    /// The byte string `b`.
    pub fn bytes(b: impl Into<Arc<[u8]>>) -> Self {
        Self::Bytes(b.into())
    }

    /// `unscaled / 10^scale`, reduced with only the primes 2 and 5 (a JSON decimal's denominator has no others), or
    /// [`CanonicalError::RationalTooWide`] for a rational wider than [`MAX_RATIONAL_BITS`] (a JSON decimal can be:
    /// `0.000...1` at a scale of 10,000 has the denominator `10^10000`), or `IntegerTooWide` for an integer wider than
    /// [`MAX_INTEGER_BITS`].
    pub(crate) fn decimal(unscaled: &BigInt, scale: usize) -> Result<Self, CanonicalError> {
        match Rational::reduce_decimal(unscaled, scale) {
            Some(Reduced::Integer(n)) => Ok(Self::integer(n)?),
            Some(Reduced::Fraction(r)) => Ok(Self::Rational(r)),
            None => Err(CanonicalError::RationalTooWide { limit: MAX_RATIONAL_BITS }),
        }
    }

    /// The number `numerator / denominator` in the single numeric domain: an integer when it is one, refused when
    /// wider than [`MAX_INTEGER_BITS`], otherwise a reduced [`Rational`], refused when its numerator or denominator is
    /// wider than [`MAX_RATIONAL_BITS`].
    pub fn number(numerator: &BigInt, denominator: &BigInt) -> Result<Self, NumberError> {
        Fraction::reduce(numerator, denominator)?.to_value()
    }

    /// An array of `items`, if within the depth limit.
    pub fn array(items: Vec<Self>) -> Result<Self, CanonicalError> {
        Array::new(items).map(Self::Array)
    }

    /// A map of `entries`, dropping null values; duplicate keys and excess depth are errors.
    pub fn map(entries: impl IntoIterator<Item = (String, Self)>) -> Result<Self, CanonicalError> {
        Map::new(entries).map(Self::Map)
    }

    /// The text, if this is text.
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::Text(t) => Some(t),
            _ => None,
        }
    }

    /// The bytes, if this is a byte string.
    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Self::Bytes(b) => Some(b),
            _ => None,
        }
    }

    /// The integer, if this is one.
    pub fn as_int(&self) -> Option<&BigInt> {
        match self {
            Self::Int(n) => Some(n),
            _ => None,
        }
    }

    /// The kind of value, for messages.
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::Null => "null",
            Self::Bool(_) => "bool",
            Self::Int(_) => "int",
            Self::Rational(_) => "rational",
            Self::Text(_) => "text",
            Self::Bytes(_) => "bytes",
            Self::Array(_) => "array",
            Self::Map(_) => "map",
        }
    }
}

// ------------------------------------------------------------------------------------------------ text

/// Shared, immutable text: derefs to [`str`], and clones in O(1). Its length in UTF-16 code units (the Scala
/// reference's `String.length`) is counted once, when it is made, and read in O(1).
#[derive(Clone)]
pub struct Text {
    text: Arc<str>,
    utf16: u64,
}

impl Text {
    fn of(text: Arc<str>) -> Self {
        let utf16 = text.chars().fold(0u64, |n, c| n.saturating_add(if c.len_utf16() == 2 { 2 } else { 1 }));
        Self { text, utf16 }
    }

    /// The text.
    pub fn as_str(&self) -> &str {
        &self.text
    }

    /// The length in UTF-16 code units. O(1): counted when the text was made.
    pub const fn utf16_len(&self) -> u64 {
        self.utf16
    }
}

// equality, order and hashing are the text's: the cached length follows from it
impl PartialEq for Text {
    fn eq(&self, other: &Self) -> bool {
        self.text == other.text
    }
}

impl Eq for Text {}

impl PartialOrd for Text {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Text {
    fn cmp(&self, other: &Self) -> Ordering {
        self.text.cmp(&other.text)
    }
}

impl core::hash::Hash for Text {
    fn hash<S: core::hash::Hasher>(&self, state: &mut S) {
        self.text.hash(state);
    }
}

impl Deref for Text {
    type Target = str;
    fn deref(&self) -> &str {
        &self.text
    }
}

impl AsRef<str> for Text {
    fn as_ref(&self) -> &str {
        &self.text
    }
}

impl Borrow<str> for Text {
    fn borrow(&self) -> &str {
        &self.text
    }
}

impl fmt::Debug for Text {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&*self.text, f)
    }
}

impl fmt::Display for Text {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&*self.text, f)
    }
}

impl PartialEq<str> for Text {
    fn eq(&self, other: &str) -> bool {
        *self.text == *other
    }
}

impl PartialEq<&str> for Text {
    fn eq(&self, other: &&str) -> bool {
        *self.text == **other
    }
}

impl PartialEq<String> for Text {
    fn eq(&self, other: &String) -> bool {
        *self.text == **other
    }
}

impl PartialEq<Text> for str {
    fn eq(&self, other: &Text) -> bool {
        *self == *other.text
    }
}

impl PartialEq<Text> for &str {
    fn eq(&self, other: &Text) -> bool {
        **self == *other.text
    }
}

impl PartialEq<Text> for String {
    fn eq(&self, other: &Text) -> bool {
        **self == *other.text
    }
}

impl From<&str> for Text {
    fn from(s: &str) -> Self {
        Self::of(Arc::from(s))
    }
}

impl From<&String> for Text {
    fn from(s: &String) -> Self {
        Self::of(Arc::from(s.as_str()))
    }
}

impl From<String> for Text {
    fn from(s: String) -> Self {
        Self::of(Arc::from(s))
    }
}

impl From<Arc<str>> for Text {
    fn from(s: Arc<str>) -> Self {
        Self::of(s)
    }
}

impl From<Text> for Arc<str> {
    fn from(t: Text) -> Self {
        t.text
    }
}

// ------------------------------------------------------------------------------------------------ numbers

/// A shared, immutable integer within [`MAX_INTEGER_BITS`]: derefs to [`BigInt`], clones in O(1), and caches its bit
/// length (so its weight) and, when it fits an `i64`, its value: comparing or encoding such an integer never reads the
/// shared payload. Built by [`Int::new`], which checks the width, or from a primitive integer, which always fits.
#[derive(Clone)]
pub struct Int {
    value: Arc<BigInt>,
    bit_length: u64,
    /// The integer itself when its bit length is under 64 (exactly when it fits an `i64`), and 0 otherwise.
    small: i64,
}

/// An integer wider than [`MAX_INTEGER_BITS`]: no [`Int`] holds one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IntegerTooWide;

impl fmt::Display for IntegerTooWide {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "an integer wider than {MAX_INTEGER_BITS} bits")
    }
}

impl core::error::Error for IntegerTooWide {}

impl From<IntegerTooWide> for CanonicalError {
    fn from(_: IntegerTooWide) -> Self {
        Self::IntegerTooWide { limit: MAX_INTEGER_BITS }
    }
}

impl Int {
    /// The integer `n`, or [`IntegerTooWide`] when it is wider than [`MAX_INTEGER_BITS`]: the only way to build a
    /// wide one.
    pub fn new(n: BigInt) -> Result<Self, IntegerTooWide> {
        let bits = bit_length(&n);
        if bits > MAX_INTEGER_BITS { Err(IntegerTooWide) } else { Ok(Self::of(n, bits)) }
    }

    /// A primitive integer, at most 128 bits: always within [`MAX_INTEGER_BITS`].
    fn small(n: BigInt) -> Self {
        let bits = bit_length(&n);
        Self::of(n, bits)
    }

    /// `n`, of Java bit length `bits`, with its value cached when it fits an `i64`.
    fn of(n: BigInt, bits: u64) -> Self {
        let small = if bits < 64 { i64::try_from(&n).unwrap_or(0) } else { 0 };
        Self { value: Arc::new(n), bit_length: bits, small }
    }

    /// The integer as an `i64`, if its bit length is under 64 (exactly when it fits). O(1): read from the cache, never
    /// from the shared payload.
    pub const fn as_small(&self) -> Option<i64> {
        if self.bit_length < 64 { Some(self.small) } else { None }
    }

    /// The integer.
    pub fn as_bigint(&self) -> &BigInt {
        &self.value
    }

    /// The integer by value; it is copied only when shared.
    pub fn into_bigint(self) -> BigInt {
        Arc::unwrap_or_clone(self.value)
    }

    /// `1 + bitLength / 64` (see [`Value::weight`]): at most 520, within [`MAX_INTEGER_BITS`].
    pub const fn weight(&self) -> u64 {
        int_weight(self.bit_length)
    }

    /// One, whatever the width (see [`Value::nodes`]).
    pub const fn nodes(&self) -> u64 {
        SCALAR_NODES
    }

    /// Java's `BigInteger.bitLength` (the Scala reference's): the bits of the minimal two's-complement form without
    /// its sign bit. O(1): computed when the integer was made.
    pub const fn bit_length(&self) -> u64 {
        self.bit_length
    }

    /// The bit length a refusal names beside the sign ([`magnitude_bits`]): `|n|`'s. O(1).
    pub fn magnitude_bits(&self) -> u64 {
        magnitude_bits(&self.value)
    }
}

/// Every primitive integer is at most 128 bits wide, so converting one is total.
macro_rules! int_from_primitive {
    ($($t:ty),*) => {$(
        impl From<$t> for Int {
            fn from(n: $t) -> Self {
                Self::small(BigInt::from(n))
            }
        }
    )*};
}

int_from_primitive!(u8, u16, u32, u64, u128, usize, i8, i16, i32, i64, i128, isize);

impl TryFrom<BigInt> for Int {
    type Error = IntegerTooWide;
    fn try_from(n: BigInt) -> Result<Self, IntegerTooWide> {
        Self::new(n)
    }
}

/// `T::try_from(&int)` as for `&BigInt`, so a matched `Value::Int(n)` converts directly.
macro_rules! try_from_int {
    ($($t:ty),*) => {$(
        impl TryFrom<&Int> for $t {
            type Error = num_bigint::TryFromBigIntError<()>;
            fn try_from(n: &Int) -> Result<Self, Self::Error> {
                Self::try_from(&*n.value)
            }
        }
    )*};
}

try_from_int!(u8, u16, u32, u64, u128, usize, i8, i16, i32, i64, i128, isize);

impl Deref for Int {
    type Target = BigInt;
    fn deref(&self) -> &BigInt {
        &self.value
    }
}

impl AsRef<BigInt> for Int {
    fn as_ref(&self) -> &BigInt {
        &self.value
    }
}

impl PartialEq for Int {
    fn eq(&self, other: &Self) -> bool {
        match (self.as_small(), other.as_small()) {
            (Some(a), Some(b)) => a == b,
            // `Arc<T: Eq>` compares pointers first, then content
            (None, None) => self.value == other.value,
            (Some(_), None) | (None, Some(_)) => false,
        }
    }
}

impl Eq for Int {}

impl PartialEq<BigInt> for Int {
    fn eq(&self, other: &BigInt) -> bool {
        *self.value == *other
    }
}

impl PartialOrd for Int {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Int {
    fn cmp(&self, other: &Self) -> Ordering {
        self.value.cmp(&other.value)
    }
}

impl fmt::Debug for Int {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&*self.value, f)
    }
}

impl fmt::Display for Int {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&*self.value, f)
    }
}

/// Why [`Value::number`] has no value (`number-error` of `shared/schemas/codec-errors.cddl`): a zero denominator, or a
/// rational or integer past the data model's bounds once in lowest terms. Rust's static types rule out its
/// `TypeMismatch`.
pub use crate::error::NumberError;

impl From<IntegerTooWide> for NumberError {
    fn from(_: IntegerTooWide) -> Self {
        Self::IntegerTooWide { limit: MAX_INTEGER_BITS }
    }
}

/// The parts of a rational are within [`MAX_RATIONAL_BITS`].
fn within_rational_bits(numerator: &BigInt, denominator: &BigInt) -> bool {
    bit_length(numerator) <= MAX_RATIONAL_BITS && bit_length(denominator) <= MAX_RATIONAL_BITS
}

/// A rational `n/d` with `d >= 2`, `gcd(|n|, d) = 1` and both within [`MAX_RATIONAL_BITS`]: never an integer. Shared:
/// clones in O(1).
#[derive(Clone, PartialEq, Eq)]
pub struct Rational(Arc<RationalParts>);

/// Equality is derived from the numerator and denominator; the weight follows from them.
#[derive(PartialEq, Eq)]
struct RationalParts {
    numerator: BigInt,
    denominator: BigInt,
    numerator_bits: u64,
    denominator_bits: u64,
    weight: u64,
}

/// `n` without its factors of 5, at most `cap` of them, and how many were removed (see [`Rational::reduce_decimal`]).
fn strip_fives(n: BigUint, cap: usize) -> (BigUint, usize) {
    let powers: Vec<(usize, BigUint)> =
        core::iter::successors(Some((1usize, BigUint::from(5u8))), |(e, p)| e.checked_mul(2).map(|e2| (e2, p * p)))
            .take_while(|(e, _)| *e <= cap)
            .collect();
    powers.iter().rev().fold((n, 0usize), |(n, count), (e, p)| {
        let within = count.checked_add(*e).is_some_and(|c| c <= cap);
        if within && (&n % p).is_zero() { (n / p, count.saturating_add(*e)) } else { (n, count) }
    })
}

/// `|a|` and `|b|`, wider first, after Euclidean steps while the wider is more than a limb wider than the other: the
/// operands left for num-bigint's binary gcd, `(g, 0)` if a step leaves no remainder. The binary gcd is quadratic in the
/// wider operand's length even against a narrow one, while a step costs a division by the narrower and drops the wider
/// by more than a limb, as Java's `BigInteger.gcd` does. Between two operands within a limb of each other's width a
/// worst case of the binary gcd's own is unchanged: a pair of consecutive Jacobsthal numbers, from which each iteration
/// removes one bit.
fn balanced(a: &BigInt, b: &BigInt) -> (BigUint, BigUint) {
    let (a, b) = (a.magnitude(), b.magnitude());
    let (mut wide, mut narrow) = if a >= b { (a.clone(), b.clone()) } else { (b.clone(), a.clone()) };
    while !narrow.is_zero() && wide.bits() > narrow.bits().saturating_add(u64::from(u64::BITS)) {
        let rest = &wide % &narrow;
        wide = core::mem::replace(&mut narrow, rest);
    }
    (wide, narrow)
}

/// `gcd(|a|, |b|)`: the binary gcd of the [`balanced`] operands.
fn gcd(a: &BigInt, b: &BigInt) -> BigUint {
    let (wide, narrow) = balanced(a, b);
    if narrow.is_zero() { wide } else { wide.gcd(&narrow) }
}

/// A fraction in lowest terms with a positive denominator, of any width: a number before [`Fraction::to_value`] checks
/// it against the data model's bounds. Its parts are private and every constructor keeps the invariant, so building a
/// value from one runs no gcd.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fraction {
    numerator: BigInt,
    denominator: BigInt,
}

impl Fraction {
    /// The integer `n`: a denominator of one is in lowest terms, with no gcd.
    pub fn integer(n: BigInt) -> Self {
        Self { numerator: n, denominator: BigInt::one() }
    }

    /// `numerator / denominator` in lowest terms (one [`gcd`], none when the denominator is one), or
    /// [`NumberError::DivisionByZero`].
    pub fn reduce(numerator: &BigInt, denominator: &BigInt) -> Result<Self, NumberError> {
        if denominator.is_zero() {
            return Err(NumberError::DivisionByZero);
        }
        if denominator.is_one() {
            return Ok(Self::integer(numerator.clone()));
        }
        let g = BigInt::from(gcd(numerator, denominator));
        let sign = if denominator.is_negative() { -BigInt::one() } else { BigInt::one() };
        let exact = |x: &BigInt| if g.is_one() { x * &sign } else { x.div_floor(&g) * &sign };
        // g >= 1 here: the denominator is non-zero, so the divisions are exact
        Ok(Self { numerator: exact(numerator), denominator: exact(denominator) })
    }

    /// The numerator, carrying the sign.
    pub const fn numerator(&self) -> &BigInt {
        &self.numerator
    }

    /// The denominator, at least 1.
    pub const fn denominator(&self) -> &BigInt {
        &self.denominator
    }

    /// `-self`: negation keeps a fraction in lowest terms.
    #[must_use]
    pub fn negate(&self) -> Self {
        Self { numerator: -&self.numerator, denominator: self.denominator.clone() }
    }

    /// `|self|`, in lowest terms as `self` is.
    #[must_use]
    pub fn abs(&self) -> Self {
        Self { numerator: self.numerator.abs(), denominator: self.denominator.clone() }
    }

    /// `1 / self`, or [`NumberError::DivisionByZero`] for zero: the parts swap, the sign moves to the numerator, and
    /// they stay coprime, with no gcd.
    pub fn inverse(&self) -> Result<Self, NumberError> {
        if self.numerator.is_zero() {
            return Err(NumberError::DivisionByZero);
        }
        let sign = if self.numerator.is_negative() { -BigInt::one() } else { BigInt::one() };
        Ok(Self { numerator: &self.denominator * &sign, denominator: self.numerator.abs() })
    }

    /// `self^exponent`: powers of coprime parts are coprime and a positive denominator's power is positive, so the
    /// result is built in lowest terms, with no gcd.
    #[must_use]
    pub fn pow(&self, exponent: usize) -> Self {
        Self {
            numerator: num_traits::pow(self.numerator.clone(), exponent),
            denominator: num_traits::pow(self.denominator.clone(), exponent),
        }
    }

    /// The number as a value, as [`Value::number`] gives it, with no gcd: an integer when the denominator is one,
    /// refused when wider than [`MAX_INTEGER_BITS`], otherwise a [`Rational`], refused when a part is wider than
    /// [`MAX_RATIONAL_BITS`].
    pub fn to_value(&self) -> Result<Value, NumberError> {
        if self.denominator.is_one() {
            Ok(Value::integer(self.numerator.clone())?)
        } else {
            Rational::checked(self.numerator.clone(), self.denominator.clone())
                .map(Value::Rational)
                .ok_or(NumberError::RationalTooWide { limit: MAX_RATIONAL_BITS })
        }
    }
}

impl From<&Rational> for Fraction {
    /// A rational is in lowest terms with a denominator of at least 2.
    fn from(r: &Rational) -> Self {
        Self { numerator: r.numerator().clone(), denominator: r.denominator().clone() }
    }
}

pub(crate) enum Reduced {
    Integer(BigInt),
    Fraction(Rational),
}

impl Rational {
    /// The only way to build one: callers have checked that it is reduced and not an integer, and it checks the width
    /// itself, so no wider rational exists.
    fn checked(numerator: BigInt, denominator: BigInt) -> Option<Self> {
        let (numerator_bits, denominator_bits) = (bit_length(&numerator), bit_length(&denominator));
        let within = numerator_bits <= MAX_RATIONAL_BITS && denominator_bits <= MAX_RATIONAL_BITS;
        let weight = rational_weight(numerator_bits, denominator_bits);
        within
            .then(|| Self(Arc::new(RationalParts { numerator, denominator, numerator_bits, denominator_bits, weight })))
    }

    /// `n/d` exactly as given, if it already satisfies the invariants (as a decoder must check): `d >= 2`, both within
    /// [`MAX_RATIONAL_BITS`] (checked first, so a wide one runs no gcd), and in lowest terms, by the one [`gcd`] that
    /// takes Euclidean steps first: a narrow part beside a wide one costs divisions and a gcd no wider than the narrow
    /// part, not a gcd quadratic in the wide one.
    pub fn new(numerator: BigInt, denominator: BigInt) -> Option<Self> {
        let valid = denominator > BigInt::one()
            && within_rational_bits(&numerator, &denominator)
            && gcd(&numerator, &denominator).is_one();
        valid.then(|| Self::checked(numerator, denominator)).flatten()
    }

    /// `unscaled / 10^scale` in lowest terms. `10^scale`'s only primes are 2 and 5, so the common factor is
    /// `2^min(v2, scale) 5^min(v5, scale)`: the twos go in one shift, and the fives by trial division by `5^(2^i)` from
    /// the largest `2^i <= scale` down, which builds `min(v5, scale)` bit by bit (about 14 divisions for a scale of
    /// 10000). The same result as [`Fraction::reduce`] against `10^scale`, without its general gcd.
    /// `None` for a rational wider than [`MAX_RATIONAL_BITS`].
    pub(crate) fn reduce_decimal(unscaled: &BigInt, scale: usize) -> Option<Reduced> {
        let magnitude = unscaled.magnitude();
        if magnitude.is_zero() {
            return Some(Reduced::Integer(BigInt::zero()));
        }
        let twos = magnitude.trailing_zeros().map_or(0, |t| usize::try_from(t).unwrap_or(usize::MAX)).min(scale);
        let (rest, fives) = strip_fives(magnitude >> twos, scale);
        let numerator = BigInt::from_biguint(unscaled.sign(), rest);
        let denominator = BigInt::from(
            num_traits::pow(BigUint::from(5u8), scale.saturating_sub(fives)) << scale.saturating_sub(twos),
        );
        if denominator.is_one() {
            Some(Reduced::Integer(numerator))
        } else {
            Self::checked(numerator, denominator).map(Reduced::Fraction)
        }
    }

    /// The numerator, carrying the sign.
    pub fn numerator(&self) -> &BigInt {
        &self.0.numerator
    }

    /// The denominator, at least 2.
    pub fn denominator(&self) -> &BigInt {
        &self.0.denominator
    }

    /// `2 + bitLength(n) / 64 + bitLength(d) / 64` (see [`Value::weight`]).
    pub fn weight(&self) -> u64 {
        self.0.weight
    }

    /// Two, its numerator and its denominator, whatever their widths (see [`Value::nodes`]).
    pub const fn nodes(&self) -> u64 {
        RATIONAL_NODES
    }

    /// The numerator's Java `bitLength` (see [`Int::bit_length`]). O(1).
    pub fn numerator_bit_length(&self) -> u64 {
        self.0.numerator_bits
    }

    /// The denominator's Java `bitLength`. O(1).
    pub fn denominator_bit_length(&self) -> u64 {
        self.0.denominator_bits
    }
}

impl fmt::Debug for Rational {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Rational")
            .field("numerator", self.numerator())
            .field("denominator", self.denominator())
            .finish()
    }
}

impl fmt::Display for Rational {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.numerator(), self.denominator())
    }
}

// ------------------------------------------------------------------------------------------------ containers

/// An array whose nesting is within [`MAX_DEPTH`]. Shared: clones in O(1); its depth, weight and nodes are cached.
#[derive(Clone)]
pub struct Array {
    /// Always present but while the array is dropped: the storage is taken out then, so its last owner can be found
    /// atomically (`Arc::into_inner`) and released without recursion.
    items: Option<Arc<Items>>,
    depth: usize,
    weight: u64,
}

/// An array's shared storage: its elements, and their node count ([`Value::nodes`]). The count is kept here rather
/// than beside the weight in [`Array`], which would make every [`Value`] 40 bytes instead of 32.
struct Items {
    values: Box<[Value]>,
    nodes: u64,
}

impl Array {
    /// The array of `items`, if within the depth limit.
    pub fn new(items: Vec<Value>) -> Result<Self, CanonicalError> {
        let depth = items.iter().map(Value::depth).max().unwrap_or(0).saturating_add(1);
        if depth > MAX_DEPTH {
            Err(CanonicalError::DepthExceeded { limit: crate::error::size(MAX_DEPTH) })
        } else {
            let (weight, nodes) =
                items.iter().fold((1, 1), |(w, n), v| (add_weight(w, v.weight()), add_weight(n, v.nodes())));
            Ok(Self { items: Some(Arc::new(Items { values: items.into_boxed_slice(), nodes })), depth, weight })
        }
    }

    /// The elements, in order.
    pub fn items(&self) -> &[Value] {
        self.items.as_deref().map_or(&[], |s| &s.values)
    }

    /// The address of the shared storage: a key for the equality memo, never a decision by itself.
    fn address(&self) -> usize {
        self.items.as_ref().map_or(0, |b| Arc::as_ptr(b).addr())
    }

    /// The elements, by value: O(n) reference-count increments, never a deep copy.
    pub fn into_items(self) -> Vec<Value> {
        self.items().to_vec()
    }

    /// The number of elements.
    pub fn len(&self) -> usize {
        self.items().len()
    }

    /// Whether the array has no elements.
    pub fn is_empty(&self) -> bool {
        self.items().is_empty()
    }

    /// See [`Value::depth`].
    pub const fn depth(&self) -> usize {
        self.depth
    }

    /// See [`Value::weight`].
    pub const fn weight(&self) -> u64 {
        self.weight
    }

    /// See [`Value::nodes`]. O(1): cached in the shared storage.
    pub fn nodes(&self) -> u64 {
        // the storage is absent only while the array is dropped, when it holds no elements
        self.items.as_ref().map_or(1, |s| s.nodes)
    }
}

/// The order of keys in an encoded map: their encodings compared bytewise (RFC 8949 section 4.2.1). For text keys
/// that is shorter UTF-8 first, then bytewise, because the head encodes the length in increasing order.
pub fn canonical_key_order(a: &str, b: &str) -> Ordering {
    a.len().cmp(&b.len()).then_with(|| a.as_bytes().cmp(b.as_bytes()))
}

// ------------------------------------------------------------------------------------------------ equality

// Equality is on content (the canonical encoding is the identity). It walks both values in step and stops at the first
// difference. The JLVM charges it by weight, so its cost must stay within a constant per unit of weight, whatever the
// values' shapes and whoever else owns their parts.
//
// A shared value's weight can be exponential in its memory (`[x, x]` nested), so the walk records the pairs it has
// proven equal and skips them when they recur. Only a heavy pair, of weight at least [`HEAVY`], is recorded or
// looked up; a light pair is compared where it is met. Whether a pair is heavy is read from its cached weight, never
// from its owners, so the bookkeeping is bounded by the weight compared, whatever is shared and whoever holds what:
// - Each heavy pair the walk meets sits at a heavy node of the first value's expanded tree, of weight `n`. The heavy
//   nodes with no heavy child have disjoint subtrees, each of weight at least `HEAVY`, so there are at most
//   `n / HEAVY` of them, and every heavy node is one of them or one of their at most `MAX_DEPTH` ancestors. So a
//   comparison makes at most `(MAX_DEPTH + 1) n / HEAVY` lookups, and as many records: under 0.004 per unit.
// - A heavy pair is opened at most once. Values hold no cycles, so it is met again only after its first opening ended:
//   with every element equal, and the pair recorded, or with the comparison over. A light pair is walked in full, at
//   most its weight, each time it is met. So a comparison never costs more than a walk of the expanded values, and a
//   DAG at most `HEAVY` per element of each distinct heavy pair, whatever its weight.
//
// An address is only ever a fast path: equal addresses are the same payload, and a pair is recorded only after its
// contents compared equal, while both values are borrowed (so neither address is freed or reused).

impl PartialEq for Value {
    fn eq(&self, other: &Self) -> bool {
        let mut c = Comparison::default();
        let first = c.seen.step(&mut c.open, self, other);
        c.run(first)
    }
}

impl Eq for Value {}

impl PartialEq for Array {
    fn eq(&self, other: &Self) -> bool {
        let mut c = Comparison::default();
        let first = c.seen.array(&mut c.open, self, other);
        c.run(first)
    }
}

impl Eq for Array {}

impl PartialEq for Map {
    fn eq(&self, other: &Self) -> bool {
        let mut c = Comparison::default();
        let first = c.seen.map(&mut c.open, self, other);
        c.run(first)
    }
}

impl Eq for Map {}

/// The address of a shared slice payload.
fn address<T>(items: &[T]) -> usize {
    items.as_ptr().addr()
}

/// The weight from which a pair is heavy: recorded once proven equal, and looked up whenever it is met (see the bound
/// above). No number is this heavy, so numbers are always compared outright.
const HEAVY: u64 = 1 << 16;

// the widest integer weighs 520, the widest rational 1040
const _: () =
    assert!(int_weight(MAX_INTEGER_BITS) < HEAVY && rational_weight(MAX_RATIONAL_BITS, MAX_RATIONAL_BITS) < HEAVY);

/// The kind of a recorded pair's payloads: the kinds that can be heavy.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Kind {
    Array,
    Map,
    Text,
    Bytes,
}

/// A kind of payload and the addresses of two of them.
type Pair = (Kind, usize, usize);

/// Two containers whose elements are being compared, and their address pair if heavy, to record once all are equal. A
/// map pair's entries are read from the [`OpenEntries`] of each side, from the bases it was opened at.
enum Frame<'a> {
    Items { a: core::slice::Iter<'a, Value>, b: core::slice::Iter<'a, Value>, record: Option<Pair> },
    Entries { a: usize, b: usize, record: Option<Pair> },
}

impl Frame<'_> {
    const fn record(&self) -> Option<Pair> {
        match self {
            Self::Items { record, .. } | Self::Entries { record, .. } => *record,
        }
    }
}

/// What comparing a pair of values found.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Step {
    /// They differ.
    Differ,
    /// They are equal: scalars, the same payload, or a heavy pair proven equal before.
    Same,
    /// Containers alike in kind, weight, depth and size, now open on the stack, their elements still to compare.
    Opened,
}

impl Step {
    const fn of(same: bool) -> Self {
        if same { Self::Same } else { Self::Differ }
    }
}

/// One comparison: an explicit stack of open container pairs (at most [`MAX_DEPTH`]), and the [`Seen`] state each step
/// reads. A step pushes the frame it opens onto the stack itself: a frame returned to the caller to push was copied once
/// more, which cost about as much as comparing a small pair.
#[derive(Default)]
struct Comparison<'a> {
    open: Vec<Frame<'a>>,
    seen: Seen<'a>,
}

/// The heavy pairs proven equal so far, and the pending entries of every open map pair, one stack per side.
#[derive(Default)]
struct Seen<'a> {
    proven: BTreeSet<Pair>,
    entries_a: OpenEntries<'a>,
    entries_b: OpenEntries<'a>,
    /// Lookups of `proven`, which the tests hold to the bound above.
    #[cfg(test)]
    lookups: usize,
}

impl Comparison<'_> {
    /// Whether the roots are equal, after `first`, their own step.
    fn run(mut self, first: Step) -> bool {
        match first {
            Step::Differ => false,
            Step::Same => true,
            Step::Opened => self.finish(),
        }
    }

    /// Compares every open container to the end, the innermost first.
    fn finish(&mut self) -> bool {
        loop {
            let Some(frame) = self.open.last_mut() else {
                return true;
            };
            let next = match frame {
                // small integers, the commonest elements, are compared here: their values are cached inline
                Frame::Items { a, b, .. } => loop {
                    let Some((x, y)) = a.next().zip(b.next()) else { break None };
                    match (x, y) {
                        (Value::Int(p), Value::Int(q)) if p.bit_length < 64 && q.bit_length < 64 => {
                            if p.small != q.small {
                                return false;
                            }
                        }
                        _ => break Some((x, y)),
                    }
                },
                // in-order entries: the trees' shapes may differ, their contents decide
                Frame::Entries { a, b, .. } => match (self.seen.entries_a.next(*a), self.seen.entries_b.next(*b)) {
                    (Some((ka, x)), Some((kb, y))) => {
                        if ka != kb {
                            return false;
                        }
                        Some((x, y))
                    }
                    (None, None) => None,
                    // maps of one length end together
                    (Some(_), None) | (None, Some(_)) => return false,
                },
            };
            if let Some((x, y)) = next {
                if self.seen.step(&mut self.open, x, y) == Step::Differ {
                    return false;
                }
            } else {
                if let Some(pair) = self.open.last().and_then(Frame::record) {
                    self.seen.proven.insert(pair);
                }
                self.open.pop();
            }
        }
    }
}

impl<'a> Seen<'a> {
    /// One pair of values: compared outright when scalars, or opened on `open` when containers alike in shape.
    fn step(&mut self, open: &mut Vec<Frame<'a>>, a: &'a Value, b: &'a Value) -> Step {
        match (a, b) {
            (Value::Array(x), Value::Array(y)) => self.array(open, x, y),
            (Value::Map(x), Value::Map(y)) => self.map(open, x, y),
            // numbers are never heavy: an integer that fits an i64 compares its cached value, a wider number its
            // payload's address and then its content
            (Value::Int(x), Value::Int(y)) => Step::of(x == y),
            (Value::Rational(x), Value::Rational(y)) => Step::of(x == y),
            (Value::Null, Value::Null) => Step::Same,
            (Value::Bool(x), Value::Bool(y)) => Step::of(x == y),
            (Value::Text(x), Value::Text(y)) => {
                if x.len() != y.len() {
                    return Step::Differ;
                }
                let pair = (Kind::Text, address(x.as_bytes()), address(y.as_bytes()));
                self.scalar(pair, sized_weight(x.len()), || x == y)
            }
            (Value::Bytes(x), Value::Bytes(y)) => {
                if x.len() != y.len() {
                    return Step::Differ;
                }
                let pair = (Kind::Bytes, address(x), address(y));
                self.scalar(pair, sized_weight(x.len()), || x == y)
            }
            _ => Step::Differ,
        }
    }

    /// Whether `record`, a heavy pair (a light one is `None`), was proven equal before: the one lookup of `proven`.
    fn proven_before(&mut self, record: Option<Pair>) -> bool {
        record.is_some_and(|pair| {
            #[cfg(test)]
            {
                self.lookups = self.lookups.saturating_add(1);
            }
            self.proven.contains(&pair)
        })
    }

    /// Two strings of one kind and length: the same payload, a heavy pair already proven equal, or compared now (and a
    /// heavy pair recorded when equal).
    fn scalar(&mut self, pair: Pair, weight: u64, equal: impl FnOnce() -> bool) -> Step {
        if pair.1 == pair.2 {
            return Step::Same;
        }
        let heavy = weight >= HEAVY;
        if self.proven_before(heavy.then_some(pair)) {
            return Step::Same;
        }
        let same = equal();
        if same && heavy {
            self.proven.insert(pair);
        }
        Step::of(same)
    }

    /// Two arrays: unequal unless alike in weight, depth (both cached) and length; then the same storage, a heavy pair
    /// already proven equal, or opened.
    fn array(&mut self, open: &mut Vec<Frame<'a>>, a: &'a Array, b: &'a Array) -> Step {
        if a.weight != b.weight || a.depth != b.depth {
            return Step::Differ;
        }
        let (x, y) = (a.items(), b.items());
        if x.len() != y.len() {
            return Step::Differ;
        }
        let pair = (Kind::Array, a.address(), b.address());
        if pair.1 == pair.2 {
            return Step::Same;
        }
        let record = (a.weight >= HEAVY).then_some(pair);
        if self.proven_before(record) {
            return Step::Same;
        }
        open.push(Frame::Items { a: x.iter(), b: y.iter(), record });
        Step::Opened
    }

    /// Two maps, as [`Seen::array`]: their lengths first (cached in the map), then weights and depths (cached in their
    /// roots).
    fn map(&mut self, open: &mut Vec<Frame<'a>>, a: &'a Map, b: &'a Map) -> Step {
        let weight = a.weight();
        if a.len() != b.len() || weight != b.weight() || a.depth() != b.depth() {
            return Step::Differ;
        }
        let pair = (Kind::Map, a.address(), b.address());
        if pair.1 == pair.2 {
            return Step::Same;
        }
        let record = (weight >= HEAVY).then_some(pair);
        if self.proven_before(record) {
            return Step::Same;
        }
        let (a, b) = (self.entries_a.open(a), self.entries_b.open(b));
        open.push(Frame::Entries { a, b, record });
        Step::Opened
    }
}

// ------------------------------------------------------------------------------------------------ formatting

/// How much of a value [`fmt::Debug`] shows, in units of [`Value::weight`]; the rest is elided as `…`. Formatting any
/// value is then bounded by this budget, however often it repeats a shared part.
pub const DEBUG_BUDGET: u64 = 1 << 16;

/// How many arrays and maps deep [`fmt::Debug`] shows; deeper ones are elided as `…`. Formatting recurses through the
/// formatter once per level shown, so this, not [`MAX_DEPTH`], bounds its native stack.
pub const DEBUG_DEPTH: usize = 16;

/// The budget left in one `fmt` call, and how deep it is. The cells live on that call's stack, never in a value.
struct Left {
    units: core::cell::Cell<u64>,
    depth: core::cell::Cell<usize>,
}

impl Left {
    const fn new(units: u64) -> Self {
        Self { units: core::cell::Cell::new(units), depth: core::cell::Cell::new(0) }
    }

    /// `show` one level deeper, or `…` past [`DEBUG_DEPTH`] or the budget.
    fn nested(
        &self,
        f: &mut fmt::Formatter<'_>,
        show: impl FnOnce(&mut fmt::Formatter<'_>) -> fmt::Result,
    ) -> fmt::Result {
        let depth = self.depth.get();
        // an elided container still costs a unit, so the output stays within the budget
        if !spend(self, 1) || depth >= DEBUG_DEPTH {
            return fmt::Debug::fmt(&Elided, f);
        }
        self.depth.set(depth.saturating_add(1));
        let shown = show(f);
        self.depth.set(depth);
        shown
    }
}

fn spend(left: &Left, weight: u64) -> bool {
    let l = left.units.get();
    let affordable = weight <= l;
    left.units.set(if affordable { l.saturating_sub(weight) } else { 0 });
    affordable
}

/// What the budget did not reach.
struct Elided;

impl fmt::Debug for Elided {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("…")
    }
}

/// A part of a value, formatted within a budget.
struct Shown<'a, T: ?Sized>(&'a T, &'a Left);

impl fmt::Debug for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        Shown(self, &Left::new(DEBUG_BUDGET)).fmt(f)
    }
}

impl fmt::Debug for Array {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        Shown(self, &Left::new(DEBUG_BUDGET)).fmt(f)
    }
}

impl fmt::Debug for Map {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        Shown(self, &Left::new(DEBUG_BUDGET)).fmt(f)
    }
}

impl fmt::Debug for Shown<'_, Value> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self(v, left) = *self;
        match v {
            Value::Array(a) => f.debug_tuple("Array").field(&Shown(a, left)).finish(),
            Value::Map(m) => f.debug_tuple("Map").field(&Shown(m, left)).finish(),
            _ if !spend(left, v.weight()) => Elided.fmt(f),
            Value::Null => f.write_str("Null"),
            Value::Bool(b) => f.debug_tuple("Bool").field(b).finish(),
            Value::Int(n) => f.debug_tuple("Int").field(n).finish(),
            Value::Rational(r) => f.debug_tuple("Rational").field(r).finish(),
            Value::Text(t) => f.debug_tuple("Text").field(t).finish(),
            Value::Bytes(b) => f.debug_tuple("Bytes").field(b).finish(),
        }
    }
}

impl fmt::Debug for Shown<'_, Array> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self(a, left) = *self;
        left.nested(f, |f| {
            f.debug_struct("Array")
                .field("items", &Shown(a.items(), left))
                .field("depth", &a.depth)
                .field("weight", &a.weight)
                .finish()
        })
    }
}

impl fmt::Debug for Shown<'_, Map> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self(m, left) = *self;
        left.nested(f, |f| {
            f.debug_struct("Map")
                .field("entries", &ShownEntries(m, left))
                .field("depth", &m.depth())
                .field("weight", &m.weight())
                .finish()
        })
    }
}

impl fmt::Debug for Shown<'_, [Value]> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self(items, left) = *self;
        let mut list = f.debug_list();
        for v in items {
            if left.units.get() == 0 {
                list.entry(&Elided);
                break;
            }
            list.entry(&Shown(v, left));
        }
        list.finish()
    }
}

/// A map's entries, formatted within a budget.
struct ShownEntries<'a>(&'a Map, &'a Left);

impl fmt::Debug for ShownEntries<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self(m, left) = *self;
        let mut list = f.debug_list();
        for (k, v) in m.entries() {
            if !spend(left, sized_weight(k.len())) {
                list.entry(&Elided);
                break;
            }
            list.entry(&(k, Shown(v, left)));
        }
        list.finish()
    }
}

#[cfg(test)]
mod fraction_tests {
    #![allow(clippy::unwrap_used, reason = "tests fail by panicking")]

    use num_integer::Integer;
    use num_traits::{One, Signed, ToPrimitive, Zero};

    use super::{
        BigInt, BigUint, Fraction, MAX_INTEGER_BITS, MAX_RATIONAL_BITS, NumberError, Rational, Value, balanced,
        bit_length, gcd,
    };

    /// `n / d` reduced by num-bigint's binary gcd alone: the reference [`Fraction::reduce`] must equal.
    fn by_gcd(n: &BigInt, d: &BigInt) -> (BigInt, BigInt) {
        let g = n.gcd(d);
        let sign = if d.is_negative() { -BigInt::one() } else { BigInt::one() };
        (n.div_floor(&g) * &sign, d.div_floor(&g) * sign)
    }

    fn parts(f: &Fraction) -> (BigInt, BigInt) {
        (f.numerator().clone(), f.denominator().clone())
    }

    /// The value of reduced parts, built by the checked constructors, not through [`Fraction`]: an integer over one,
    /// otherwise a [`Rational`] (whose constructor checks lowest terms and the width itself).
    fn value_of((n, d): (BigInt, BigInt)) -> Result<Value, NumberError> {
        if d.is_one() {
            Value::integer(n).map_err(NumberError::from)
        } else {
            Rational::new(n, d).map(Value::Rational).ok_or(NumberError::RationalTooWide { limit: MAX_RATIONAL_BITS })
        }
    }

    /// Wide over narrow, narrow over wide, equal widths, shared factors, signs and zero: the Euclidean steps first
    /// give the plain gcd's reduction; a value built from the fraction is [`Value::number`]'s; inverse and power
    /// built with no gcd are the reductions of the swapped and raised parts.
    #[test]
    fn a_fraction_is_the_plain_gcd_reduction() {
        let wide = (BigInt::one() << 4095u32) - BigInt::one();
        let wide_even = BigInt::one() << 4095u32;
        let other = (BigInt::one() << 4000u32) * BigInt::from(3u8) + BigInt::from(7u8);
        let numbers = [
            BigInt::zero(),
            BigInt::one(),
            BigInt::from(-1),
            BigInt::from(2u8),
            BigInt::from(-6),
            BigInt::from(10u8),
            BigInt::from(15u8),
            wide.clone(),
            -wide.clone(),
            wide_even.clone(),
            &wide * BigInt::from(6u8),
            other.clone(),
            -(&other * BigInt::from(5u8)),
        ];
        for n in &numbers {
            assert_eq!(Fraction::reduce(n, &BigInt::zero()), Err(NumberError::DivisionByZero), "{n} / 0");
            for d in numbers.iter().filter(|d| !d.is_zero()) {
                let f = Fraction::reduce(n, d).unwrap();
                assert_eq!(parts(&f), by_gcd(n, d), "{n} / {d}");
                assert_eq!(f.to_value(), value_of(by_gcd(n, d)), "{n} / {d}");
                assert_eq!(Value::number(n, d), f.to_value(), "{n} / {d}");
                let inverse = (!n.is_zero()).then(|| by_gcd(d, n));
                assert_eq!(f.inverse().ok().map(|i| parts(&i)), inverse, "1 / ({n} / {d})");
                for e in [0usize, 1, 2, 3] {
                    let raised = by_gcd(&num_traits::pow(n.clone(), e), &num_traits::pow(d.clone(), e));
                    assert_eq!(parts(&f.pow(e)), raised, "({n} / {d}) ^ {e}");
                }
                assert_eq!(parts(&f.negate()), by_gcd(&-n, d), "-({n} / {d})");
                assert_eq!(parts(&f.abs()), by_gcd(&n.abs(), &d.abs()), "|{n} / {d}|");
            }
        }
        assert_eq!(
            Fraction::reduce(&BigInt::zero(), &BigInt::from(-3)).unwrap().inverse(),
            Err(NumberError::DivisionByZero)
        );
    }

    /// The binary gcd is left operands within a limb of each other's width: Euclidean steps take a narrow part beside a
    /// wide one to operands no wider than the narrow part, one step or several, and two operands already within a limb
    /// are left as they are, wider first. A step that divides exactly leaves `(g, 0)`. Exact values computed
    /// independently: `2^33219 - 1 = 2^65 (2^33154 - 1) + 2^65 - 1`, and `2^16000 + 1` divides `2^32000 - 1`.
    #[test]
    fn the_binary_gcd_is_left_operands_within_a_limb_of_each_other() {
        let near = BigInt::from(2u8) * num_traits::pow(BigInt::from(10u8), 9999) - BigInt::one();
        let five = num_traits::pow(BigInt::from(5u8), 14306);
        let ones = (BigInt::one() << 33219u32) - BigInt::one();
        let sparse = (BigInt::one() << 16000u32) + BigInt::one();
        let mag = |n: &BigInt| n.magnitude().clone();
        let small = |n: u64| BigUint::from(n);
        assert_eq!(balanced(&near, &BigInt::from(2u8)), (small(2), small(1)), "(2 * 10^9999 - 1) / 2");
        assert_eq!(balanced(&BigInt::from(-2), &near), (small(2), small(1)), "-2 / (2 * 10^9999 - 1)");
        assert_eq!(balanced(&BigInt::one(), &five), (small(1), small(0)), "1 / 5^14306");
        assert_eq!(balanced(&BigInt::from(5u8), &-five.clone()), (small(5), small(0)), "5 / -5^14306");
        assert_eq!(balanced(&BigInt::zero(), &near), (mag(&near), small(0)), "0 / (2 * 10^9999 - 1)");
        assert_eq!(
            balanced(&ones, &(&ones >> 65u32)),
            (small(u64::MAX) * 2u8 + 1u8, small(15)),
            "two steps, then 65 and 4 bits"
        );
        assert_eq!(
            balanced(&sparse, &ones),
            (mag(&((BigInt::one() << 153u32) + BigInt::one())), mag(&(BigInt::from(31u8) << 148u32))),
            "three steps, then 154 and 153 bits"
        );
        // 64 bits apart is within a limb, exactly at the threshold; 65 apart took a step above
        for (a, b) in [
            (near.clone(), &near - BigInt::from(2u8)),
            (ones.clone(), &ones >> 63u32),
            (ones.clone(), &ones >> 64u32),
            (five.clone(), five.clone()),
        ] {
            assert_eq!(
                balanced(&b, &a),
                (mag(&a), mag(&b)),
                "{} and {} bits are within a limb",
                bit_length(&a),
                bit_length(&b)
            );
        }
        assert_eq!(gcd(&ones, &sparse), small(1));
        assert_eq!(gcd(&-ones.clone(), &((BigInt::one() << 15u32) - BigInt::one())), small(7), "2^gcd(33219, 15) - 1");
        assert_eq!(gcd(&five, &BigInt::from(-10)), small(5));
        assert_eq!(gcd(&BigInt::zero(), &BigInt::zero()), small(0));
    }

    /// A rational is read exactly as given when its denominator is at least 2 and its parts are coprime, and refused
    /// otherwise. Each part at or within two bits of the width bound is set beside each narrow one, either way round
    /// and with either sign (where num-bigint's binary gcd alone is quadratic in the wide part): coprimality is decided
    /// independently, from `wide mod narrow`. A zero numerator, and a denominator of 1, 0 or below, are refused.
    #[test]
    fn a_rational_is_read_as_given_exactly_when_its_parts_are_coprime() {
        fn small_gcd(a: u64, b: u64) -> u64 {
            if b == 0 { a } else { small_gcd(b, a % b) }
        }
        let near = BigInt::from(2u8) * num_traits::pow(BigInt::from(10u8), 9999) - BigInt::one();
        let wide = [
            near.clone(),
            num_traits::pow(BigInt::from(5u8), 14306),
            num_traits::pow(BigInt::from(3u8), 20958),
            &near * BigInt::from(3u8),
        ];
        assert_eq!(wide.each_ref().map(bit_length), [33217, 33218, 33218, MAX_RATIONAL_BITS]);
        let (mut read, mut refused) = (0usize, 0usize);
        for w in &wide {
            for narrow in [1u64, 2, 3, 5, 6, 7, 10, 15, 4_294_967_291] {
                let coprime = small_gcd(narrow, (w % narrow).to_u64().unwrap()) == 1;
                let s = BigInt::from(narrow);
                for (n, d) in
                    [(w.clone(), s.clone()), (-w.clone(), s.clone()), (s.clone(), w.clone()), (-s.clone(), w.clone())]
                {
                    let expected = (d > BigInt::one() && coprime).then(|| (n.clone(), d.clone()));
                    let built =
                        Rational::new(n.clone(), d.clone()).map(|r| (r.numerator().clone(), r.denominator().clone()));
                    assert_eq!(built, expected, "{} / {} bits", bit_length(&n), bit_length(&d));
                    if expected.is_some() { read += 1 } else { refused += 1 }
                }
            }
        }
        assert_eq!((read, refused), (100, 44), "coprime pairs read; pairs sharing a factor, and over 1, refused");
        for d in [BigInt::from(2u8), near.clone()] {
            assert_eq!(Rational::new(BigInt::zero(), d.clone()), None, "0 / {} bits", bit_length(&d));
        }
        for n in [BigInt::one(), BigInt::from(-3), near.clone()] {
            for d in [BigInt::one(), BigInt::zero(), BigInt::from(-1), BigInt::from(-2), -near.clone()] {
                assert_eq!(
                    Rational::new(n.clone(), d.clone()),
                    None,
                    "{} bits / {:?} {} bits",
                    bit_length(&n),
                    d.sign(),
                    bit_length(&d)
                );
            }
        }
    }

    /// At the data model's bounds a fraction's value is the rational or integer, and one bit past them the exact
    /// refusal, whichever part is wide and whatever its sign.
    #[test]
    fn a_fraction_past_the_bounds_is_refused_by_width() {
        let widest = (BigInt::one() << MAX_RATIONAL_BITS) - BigInt::one();
        let past = BigInt::one() << MAX_RATIONAL_BITS;
        let widest_integer = (BigInt::one() << MAX_INTEGER_BITS) - BigInt::one();
        let three = BigInt::from(3u8);
        let value = |n: &BigInt, d: &BigInt| Fraction::reduce(n, d).unwrap().to_value();
        let rational = |n: &BigInt, d: &BigInt| Value::Rational(Rational::new(n.clone(), d.clone()).unwrap());
        assert_eq!(value(&widest, &three), Ok(rational(&widest, &three)));
        assert_eq!(value(&-&widest, &three), Ok(rational(&-&widest, &three)));
        assert_eq!(value(&three, &widest), Ok(rational(&three, &widest)));
        assert_eq!(value(&three, &-&widest), Ok(rational(&-&three, &widest)));
        // `2^bound + 1` is odd, so over 2 it stays one bit too wide
        let (odd_past, two) = (&past + BigInt::one(), BigInt::from(2u8));
        assert_eq!(value(&odd_past, &two), Err(NumberError::RationalTooWide { limit: MAX_RATIONAL_BITS }));
        assert_eq!(value(&-&odd_past, &two), Err(NumberError::RationalTooWide { limit: MAX_RATIONAL_BITS }));
        assert_eq!(value(&two, &odd_past), Err(NumberError::RationalTooWide { limit: MAX_RATIONAL_BITS }));
        assert_eq!(value(&two, &-&odd_past), Err(NumberError::RationalTooWide { limit: MAX_RATIONAL_BITS }));
        // reduced first: a numerator and denominator with a common factor, wider together, are within the bounds
        assert_eq!(value(&(&widest * &three), &(&three * &three)), Ok(rational(&widest, &three)));
        assert_eq!(
            Fraction::integer(widest_integer.clone()).to_value(),
            Ok(Value::integer(widest_integer.clone()).unwrap())
        );
        assert_eq!(Fraction::integer(-&widest_integer).to_value(), Ok(Value::integer(-&widest_integer).unwrap()));
        let past_integer = BigInt::one() << MAX_INTEGER_BITS;
        assert_eq!(
            value(&(&past_integer * &three), &three),
            Err(NumberError::IntegerTooWide { limit: MAX_INTEGER_BITS })
        );
        assert_eq!(
            Fraction::integer(past_integer).to_value(),
            Err(NumberError::IntegerTooWide { limit: MAX_INTEGER_BITS })
        );
    }
}

#[cfg(test)]
mod decimal_tests {
    #![allow(clippy::unwrap_used, clippy::panic, reason = "tests fail by panicking")]

    use super::{BigInt, Value};

    /// Every shape of shared factor: none, only twos, only fives, both past the scale, and the sign.
    #[test]
    fn reducing_by_two_and_five_is_the_gcd_reduction() {
        let ten = BigInt::from(10u8);
        let numerators = [0i64, 1, -1, 2, 5, 10, 16, 25, 125, 640, 3125, -7_812_500, 999, 1_000_000, 2_048_000_000]
            .into_iter()
            .map(BigInt::from)
            .chain([num_traits::pow(BigInt::from(5u8), 20_000), num_traits::pow(BigInt::from(2u8), 20_000) * 3]);
        for n in numerators {
            for scale in [0usize, 1, 2, 3, 7, 8, 9, 64, 1000, 10_000] {
                // the same value, or both refused as too wide (5^20000 over a small scale)
                let general = Value::number(&n, &num_traits::pow(ten.clone(), scale)).ok();
                assert_eq!(Value::decimal(&n, scale).ok(), general, "{} / 10^{scale}", n.bits());
            }
        }
    }
}

#[cfg(test)]
mod equality_tests {
    #![allow(clippy::unwrap_used, clippy::panic, clippy::arithmetic_side_effects, reason = "tests fail by panicking")]

    use alloc::string::{String, ToString};
    use alloc::vec;
    use alloc::vec::Vec;

    use super::{Comparison, HEAVY, MAX_DEPTH, Map, Step, Text, Value};

    /// Whether `a` and `b` are equal, and how many pairs the comparison recorded, checked against the bound: at most
    /// `MAX_DEPTH + 1` records, and as many lookups, per `HEAVY` units of the first value's weight.
    fn compared(a: &Value, b: &Value) -> (bool, usize) {
        let mut c = Comparison::default();
        let equal = match c.seen.step(&mut c.open, a, b) {
            Step::Differ => false,
            Step::Same => true,
            Step::Opened => c.finish(),
        };
        let records = c.seen.proven.len();
        let bound = u128::from(a.weight()) * (u128::try_from(MAX_DEPTH).unwrap() + 1);
        assert!(u128::try_from(records).unwrap() * u128::from(HEAVY) <= bound, "{records} records over the bound");
        let lookups = c.seen.lookups;
        assert!(u128::try_from(lookups).unwrap() * u128::from(HEAVY) <= bound, "{lookups} lookups over the bound");
        (equal, records)
    }

    fn array(items: Vec<Value>) -> Value {
        Value::array(items).unwrap()
    }

    /// The lightest heavy text: `HEAVY - 1` bytes, of weight `HEAVY`.
    fn heavy_text() -> Value {
        Value::text("h".repeat(usize::try_from(HEAVY).unwrap() - 1))
    }

    /// `[x, x]` nested `k` deep over `leaf`.
    fn doubled(leaf: Value, k: usize) -> Value {
        (0..k).fold(leaf, |v, _| array(vec![v.clone(), v]))
    }

    /// A binary tree of `depth` levels over copies of `leaf`, every node its own allocation.
    fn tree(leaf: &dyn Fn() -> Value, depth: usize) -> Value {
        if depth == 0 { leaf() } else { array(vec![tree(leaf, depth - 1), tree(leaf, depth - 1)]) }
    }

    /// `{k0: .., k1: ..}` over two subtrees, `depth` levels.
    fn map_tree(leaf: &dyn Fn() -> Value, depth: usize) -> Value {
        if depth == 0 {
            leaf()
        } else {
            Value::map([("k0".to_string(), map_tree(leaf, depth - 1)), ("k1".to_string(), map_tree(leaf, depth - 1))])
                .unwrap()
        }
    }

    /// A clone of every part of `v`, `v` included: an outside owner for each.
    fn every_part(v: &Value, out: &mut Vec<Value>) {
        out.push(v.clone());
        match v {
            Value::Array(a) => a.items().iter().for_each(|x| every_part(x, out)),
            Value::Map(m) => m.values().for_each(|x| every_part(x, out)),
            _ => {}
        }
    }

    /// The records of `a == b` under each pattern of outside owners: none, the roots', every part's, and a child of each
    /// root's; then of `[a] == [b]` with `a` and `b` held, and of each map updated with a new key while it is held.
    fn under_every_owner(a: &Value, b: &Value) -> Vec<(bool, usize)> {
        let mut out = vec![compared(a, b)];
        let roots = (a.clone(), b.clone());
        out.push(compared(a, b));
        drop(roots);
        let mut held = Vec::new();
        every_part(a, &mut held);
        every_part(b, &mut held);
        out.push(compared(a, b));
        drop(held);
        let children: Vec<Value> = [a, b]
            .iter()
            .filter_map(|v| match v {
                Value::Array(x) => x.items().first().cloned(),
                Value::Map(m) => m.values().next().cloned(),
                _ => None,
            })
            .collect();
        out.push(compared(a, b));
        drop(children);
        out.push(compared(&array(vec![a.clone()]), &array(vec![b.clone()])));
        if let (Value::Map(x), Value::Map(y)) = (a, b) {
            let z = || Value::int(1);
            let (x2, y2) = (x.updated(Text::from("z"), z()).unwrap(), y.updated(Text::from("z"), z()).unwrap());
            out.push(compared(&Value::Map(x2), &Value::Map(y2)));
        }
        out
    }

    #[test]
    fn light_pairs_are_never_recorded_whoever_owns_them() {
        let long = "x".repeat(100);
        let leaves: [&dyn Fn() -> Value; 4] = [
            &|| Value::int(7),
            &|| Value::integer(num_bigint::BigInt::from(1) << 1000).unwrap(),
            &|| Value::text(long.as_str()),
            &|| Value::bytes(long.as_bytes()),
        ];
        for leaf in leaves {
            // at most 256 * 101 + 255 units: every pair light
            let (a, b) = (tree(leaf, 8), tree(leaf, 8));
            assert!(a.weight() < HEAVY);
            assert_eq!(under_every_owner(&a, &b), [(true, 0); 5], "trees");
            let (c, d) = (map_tree(leaf, 6), map_tree(leaf, 6));
            assert!(c.weight() < HEAVY);
            assert_eq!(under_every_owner(&c, &d), [(true, 0); 6], "map trees");
        }
        // the heaviest light DAG, 2^16 - 1 units, is walked in full: 2^15 leaf pairs
        let (a, b) = (doubled(Value::int(1), 15), doubled(Value::int(1), 15));
        assert_eq!(a.weight(), HEAVY - 1);
        assert_eq!(compared(&a, &b), (true, 0), "a light DAG");
        let other = array(vec![
            tree(&|| Value::int(7), 7),
            array(vec![tree(&|| Value::int(7), 6), {
                let differs = tree(&|| Value::int(7), 6);
                let Value::Array(x) = &differs else { panic!("an array") };
                let mut items = x.items().to_vec();
                items[1] = tree(&|| Value::int(8), 5);
                array(items)
            }]),
        ]);
        assert_eq!(compared(&tree(&|| Value::int(7), 8), &other), (false, 0), "differing in the last leaf");
    }

    #[test]
    fn heavy_pairs_are_recorded_whoever_owns_them() {
        // 1000-byte texts, 1001 units: a subtree of height h weighs 1002 * 2^h - 1, heavy from h = 7, so the root and
        // its two children are recorded, and the wrapper over the root as well
        let leaf = || Value::text("t".repeat(1000));
        let (a, b) = (tree(&leaf, 8), tree(&leaf, 8));
        assert_eq!(a.weight(), 1002 * 256 - 1);
        assert_eq!(under_every_owner(&a, &b), [(true, 3), (true, 3), (true, 3), (true, 3), (true, 4)]);
        // a map tree of depth d over them weighs 1008 * 2^d - 7: heavy from depth 7, so again the root and its two
        // children; an update with a new key adds a light entry
        let (c, d) = (map_tree(&leaf, 8), map_tree(&leaf, 8));
        assert_eq!(c.weight(), 1008 * 256 - 7);
        assert_eq!(under_every_owner(&c, &d), [(true, 3), (true, 3), (true, 3), (true, 3), (true, 4), (true, 3)]);
    }

    /// `[[...[payload]...]]`, `length` arrays deep.
    fn broom(payload: Value, length: usize) -> Value {
        (0..length).fold(payload, |v, _| array(vec![v]))
    }

    #[test]
    fn brooms_reach_the_bound_and_keep_to_it() {
        // the most records per unit: every heavy node above a minimal one, each over the lightest heavy payload
        let brooms = |payload: &dyn Fn() -> Value| array((0..4).map(|_| broom(payload(), MAX_DEPTH - 1)).collect());
        let (own_a, own_b) = (brooms(&heavy_text), brooms(&heavy_text));
        assert_eq!(own_a.depth(), MAX_DEPTH);
        assert_eq!(own_a.weight(), 1 + 4 * (HEAVY + 255));
        // the root, and for each broom 255 arrays and its text; the bound allows 1032
        assert_eq!(compared(&own_a, &own_b), (true, 1 + 4 * 256));
        // one payload under every broom of a side: its pair is recorded once
        let (text_a, text_b) = (heavy_text(), heavy_text());
        let (one_a, one_b) = (brooms(&|| text_a.clone()), brooms(&|| text_b.clone()));
        assert_eq!(compared(&one_a, &one_b), (true, 1 + 4 * 255 + 1));
        let other = Value::text("i".repeat(usize::try_from(HEAVY).unwrap() - 1));
        assert_eq!(compared(&one_a, &brooms(&|| other.clone())), (false, 0), "a differing payload");
    }

    #[test]
    fn a_caterpillar_records_its_spine_and_legs() {
        // `[leg, [leg, [... [leg, leg]]]]`, 255 deep over heavy legs: every spine array and every leg is heavy
        let caterpillar = || (0..MAX_DEPTH - 1).fold(heavy_text(), |rest, _| array(vec![heavy_text(), rest]));
        let (a, b) = (caterpillar(), caterpillar());
        assert_eq!(compared(&a, &b), (true, 255 + 256));
    }

    #[test]
    fn a_doubled_dag_records_its_heavy_levels_once() {
        for k in [1usize, 2, 10, 60] {
            // level j weighs 2^(j + 1) - 1: heavy from 16
            let (a, b) = (doubled(Value::int(1), k), doubled(Value::int(1), k));
            assert_eq!(compared(&a, &b), (true, k.saturating_sub(15)), "doubled {k}");
            // over a heavy text, every level is heavy, and the text pair too
            let (a, b) = (doubled(heavy_text(), k), doubled(heavy_text(), k));
            assert_eq!(compared(&a, &b), (true, k + 1), "doubled {k} over a heavy text");
        }
    }

    /// `[[c, c], [c, c]]` with two distinct inner arrays: each held once, `c` held four times.
    fn alternating(c: Value) -> Value {
        array(vec![array(vec![c.clone(), c.clone()]), array(vec![c.clone(), c])])
    }

    #[test]
    fn sharing_on_alternate_levels_of_each_side_is_compared_once_per_heavy_pair() {
        // a: shared at even depths from 2, held once at odd ones; b the other way round, as [s, s] over the same
        // construction one level shorter. Both expand to the complete binary tree of depth 60 over 1, whose nodes of
        // height 16 and up (depth 44 and up) are heavy. They meet as the root's pair and two distinct pairs at each
        // depth from 1 to 44: each opened once, and the light pairs below the deepest walked in full
        let levels = 30;
        let leaf = Value::int(1);
        let even = (0..levels).fold(leaf.clone(), |v, _| alternating(v));
        let half = (0..levels - 1).fold(array(vec![leaf.clone(), leaf]), |v, _| alternating(v));
        let odd = array(vec![half.clone(), half]);
        assert_eq!(even.weight(), odd.weight(), "the same tree");
        assert_eq!(compared(&even, &odd), (true, 1 + 2 * 44));
        assert_eq!(compared(&odd, &even), (true, 1 + 2 * 44));
        let half = (0..levels - 1).fold(array(vec![Value::int(1), Value::int(2)]), |v, _| alternating(v));
        let differing = array(vec![half.clone(), half]);
        assert!(!compared(&even, &differing).0, "a differing leaf");
    }

    /// `[{a: v, b: 0, c: 0}, {a: v, b: 0, c: 1}]`: the second map is the first updated, so they share the node that
    /// holds `v`, and `v` has that node as its one owner.
    fn through_a_shared_node(v: Value) -> Value {
        let zero = Value::int(0);
        let m = Map::new([("a".to_string(), v), ("b".to_string(), zero.clone()), ("c".to_string(), zero)]).unwrap();
        let updated = m.updated(Text::from("c"), Value::int(1)).unwrap();
        array(vec![Value::Map(m), Value::Map(updated)])
    }

    #[test]
    fn entries_reached_through_a_shared_map_node_are_compared_once_per_heavy_pair() {
        let k = 60;
        let built = |leaf: i64| (0..k).fold(Value::int(leaf), |v, _| through_a_shared_node(v));
        let (a, b) = (built(5), built(5));
        // level j's array weighs 20 * 2^j - 19, heavy from 12, and its maps 9 more than level j - 1's array, heavy
        // from 13: each a distinct pair, the array reached through both maps' shared node and recorded once
        assert_eq!(compared(&a, &b), (true, (k - 11) + 2 * (k - 12)));
        assert!(!compared(&a, &built(6)).0, "a differing leaf");
    }

    #[test]
    fn keys_are_compared_where_maps_meet() {
        let m = |key: &str| Value::map([(String::from(key), heavy_text())]).unwrap();
        assert_eq!(compared(&m("a"), &m("a")), (true, 2));
        assert_eq!(compared(&m("a"), &m("b")), (false, 0));
    }
}
