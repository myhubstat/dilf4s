//! The dilf4s deterministic CBOR profile (docs/specs/canonical-encoding.md section 2).

use alloc::vec::Vec;
use core::convert::Infallible;
use core::fmt;

use num_bigint::{BigInt, Sign};
use num_traits::One;

use crate::error::{CanonicalError, NonCanonicalReason, UnsupportedItem, size};
use crate::hash::{Hasher, Hashing};
use crate::metering::{self, Allowance, InputCharge, Stopped, Unlimited};
use crate::value::{
    Array, Entries, MAX_DEPTH, MAX_INTEGER_BITS, MAX_RATIONAL_BITS, Map, Rational, Text, Value, bit_length,
};

const TAG_POSITIVE_BIGNUM: u64 = 2;
const TAG_NEGATIVE_BIGNUM: u64 = 3;
const TAG_RATIONAL: u64 = 30;

const MAJOR_UNSIGNED: u8 = 0;
const MAJOR_NEGATIVE: u8 = 1;
const MAJOR_BYTES: u8 = 2;
const MAJOR_TEXT: u8 = 3;
const MAJOR_ARRAY: u8 = 4;
const MAJOR_MAP: u8 = 5;
const MAJOR_TAG: u8 = 6;
const MAJOR_SIMPLE: u8 = 7;

// ------------------------------------------------------------------------------------------------ encoding

/// The codec ceiling, 2^31 - 9 bytes (`canonical-max-encoded-bytes`, conformance.md section 4): the longest encoding
/// or value commitment any call builds or hashes, in every SDK. A caller's larger limit is applied as it.
pub const MAX_ENCODED_BYTES: usize = crate::generated::limits::as_usize::CANONICAL_MAX_ENCODED_BYTES;

/// No canonical encoding is longer than this many bytes per unit of its value's weight: a head is at most 9 bytes for a
/// node of weight at least 1, a text or byte string adds its length (which its weight counts), and a number of `l` whole
/// limbs takes at most `8 (l + 1)` bytes and its tags' heads, for a weight of at least `1 + l`.
pub const ENCODING_PER_WEIGHT: u64 = 32;

/// The canonical encoding of `value`: [`encode_within`] at [`MAX_ENCODED_BYTES`]. Every [`Value`] has exactly one, but
/// a value built with shared parts (`[x, x]` nested `k` deep weighs `2^k`) can encode to far more than it occupies:
/// past the ceiling it is [`TooLarge`] with the ceiling, refused from the weight alone when the weight is over.
pub fn encode(value: &Value) -> Result<Vec<u8>, TooLarge> {
    encode_within(value, MAX_ENCODED_BYTES)
}

/// Streams the canonical encoding of `value` into `hashing`, as [`encode`] would write it, without building it:
/// [`encode_into_within`] at [`MAX_ENCODED_BYTES`], so a hash refuses exactly what a buffer refuses.
pub fn encode_into<H: Hasher>(hashing: &mut Hashing<H>, value: &Value) -> Result<(), TooLarge> {
    encode_into_within(hashing, value, MAX_ENCODED_BYTES)
}

/// Streams the canonical encoding of `value` into `hashing` if it is at most `max_bytes` long (applied as
/// [`encode_within`] applies it), and otherwise refuses with [`TooLarge`] before the hash absorbs a byte: from the weight
/// alone when it is over the limit or within `1 / `[`ENCODING_PER_WEIGHT`] of it, and otherwise measured first
/// ([`encoded_len_within`], O(min(weight, limit))). Then the same walk as [`encode`], writing into the hash instead of a
/// buffer: O([`Value::weight`]) time, and the memory is the hash's state, [`STAGED_BYTES`] staged and the walk's stacks
/// (one entry per level of nesting, and a map's own height), never the encoding.
pub fn encode_into_within<H: Hasher>(
    hashing: &mut Hashing<H>,
    value: &Value,
    max_bytes: usize,
) -> Result<(), TooLarge> {
    fits(value, applied(max_bytes))?;
    stream_value(hashing, value);
    Ok(())
}

/// Whether `value`'s encoding is at most `max` bytes (a limit already applied), settled before anything is written or
/// absorbed: from the weight alone when it is over the limit or within `1 / `[`ENCODING_PER_WEIGHT`] of it, and otherwise
/// measured (O(min(weight, `max`)), no allocation).
pub(crate) fn fits(value: &Value, max: usize) -> Result<(), TooLarge> {
    if !bounded_by_weight(value, 0, max) {
        budgeted(value.weight(), max, None, |sink| write_value(sink, value))?;
    }
    Ok(())
}

/// Streams `value`'s encoding into `hashing`, its length already checked ([`fits`]).
pub(crate) fn stream_value<H: Hasher>(hashing: &mut Hashing<H>, value: &Value) {
    stream(hashing, |s| write_value(s, value));
}

/// A text whose canonical encoding (its head, then its UTF-8 bytes) is at most [`MAX_ENCODED_BYTES`] long, checked by
/// [`encodable_text`] from its length alone, so streaming it cannot be refused. The text is borrowed: never copied into a
/// [`Value`] to be encoded.
#[derive(Clone, Copy, Debug)]
pub struct EncodableText<'a>(&'a str);

/// `text`, if its encoding is within the ceiling, known in O(1) from its length; past it, [`TooLarge`] with the ceiling.
pub fn encodable_text(text: &str) -> Result<EncodableText<'_>, TooLarge> {
    if shortest_fits(text.len()) { Ok(EncodableText(text)) } else { Err(TooLarge { limit: MAX_ENCODED_BYTES }) }
}

impl EncodableText<'_> {
    /// Streams the text's canonical encoding into `hashing`: the bytes [`encode`] writes for it as a [`Value`].
    pub fn stream_into<H: Hasher>(self, hashing: &mut Hashing<H>) {
        stream(hashing, |s| write_text(s, self.0));
    }
}

/// Whether a head carrying `count` and then at least `count` bytes can be within the ceiling: a text of `count` bytes
/// exactly, or an array of `count` elements (each at least a byte) at the shortest.
pub(crate) fn shortest_fits(count: usize) -> bool {
    let n = length(count);
    head_len(n).saturating_add(n) <= length(MAX_ENCODED_BYTES)
}

/// The length of the shortest-form head carrying `argument` ([`head`]), in bytes.
const fn head_len(argument: u64) -> u64 {
    if argument < 24 {
        1
    } else if argument < 0x100 {
        2
    } else if argument < 0x1_0000 {
        3
    } else if argument < 0x1_0000_0000 {
        5
    } else {
        9
    }
}

/// Whether an output of `prefix` bytes and then `value`'s encoding is at most `max` bytes, known from the weight alone:
/// no encoding is longer than [`ENCODING_PER_WEIGHT`] bytes per unit of weight.
pub(crate) fn bounded_by_weight(value: &Value, prefix: u64, max: usize) -> bool {
    value.weight().saturating_mul(ENCODING_PER_WEIGHT).saturating_add(prefix) <= length(max)
}

/// Writes into `hashing` through a [`Staged`] sink, then absorbs what is staged.
pub(crate) fn stream<H: Hasher>(
    hashing: &mut Hashing<H>,
    write: impl FnOnce(&mut Staged<'_, H>) -> Result<(), Infallible>,
) {
    let mut staged = Staged::new(hashing);
    match write(&mut staged) {
        Ok(()) => staged.flush(),
        Err(never) => match never {},
    }
}

/// A value whose canonical encoding or JSON is longer than a limit. It carries the limit only: how far past it the output
/// goes is never measured (docs/specs/conformance.md).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TooLarge {
    /// The limit as applied, in bytes: never past the ceiling ([`MAX_ENCODED_BYTES`], or
    /// [`crate::json::MAX_RENDER_BYTES`] for JSON).
    pub limit: usize,
}

impl fmt::Display for TooLarge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "the encoding is over {} bytes", self.limit)
    }
}

impl core::error::Error for TooLarge {}

/// The wire form of [`TooLarge`]: `encode-error`'s `TooLarge` (`shared/schemas/codec-errors.cddl`). Rust's static types
/// rule out its `TypeMismatch`.
impl From<TooLarge> for crate::error::EncodeError {
    fn from(t: TooLarge) -> Self {
        Self::TooLarge { limit: crate::error::ceilinged(t.limit) }
    }
}

/// A byte limit as an encoding applies it: at most [`MAX_ENCODED_BYTES`], the ceiling (conformance.md section 4). No
/// encoding is longer, so a larger limit refuses exactly what the ceiling does, and is reported as it.
pub(crate) const fn applied(max_bytes: usize) -> usize {
    if max_bytes < MAX_ENCODED_BYTES { max_bytes } else { MAX_ENCODED_BYTES }
}

/// The canonical encoding of `value`, if it is at most `max_bytes` long (a limit past [`MAX_ENCODED_BYTES`] is the
/// ceiling); it never holds more than the limit.
///
/// O(min(weight, `max_bytes`)), and no allocation beyond the output: every encoding is at least as long as the value's
/// [`Value::weight`] (each node's head is a byte, text and byte strings add their length, a number of `l` whole limbs
/// takes at least `l` bytes more), so a weight over the limit is refused at once; each node visited writes a byte
/// before its children, so the walk stops within `max_bytes + 1` nodes; and a number's length is known from its bit
/// length, so it is checked against the budget before its bytes are streamed out limb by limb.
pub fn encode_within(value: &Value, max_bytes: usize) -> Result<Vec<u8>, TooLarge> {
    let mut out = Vec::new();
    within(value, max_bytes, Some(&mut out))?;
    Ok(out)
}

/// The length of `value`'s canonical encoding, if it is at most `max_bytes`, counted without encoding it, with the
/// bounds and the refusal of [`encode_within`].
pub fn encoded_len_within(value: &Value, max_bytes: usize) -> Result<usize, TooLarge> {
    within(value, max_bytes, None)
}

/// The length of `value`'s canonical encoding if it is at most `max` bytes, with no ceiling but `max`: the walk stops
/// once it passes it.
pub(crate) fn measured_within(value: &Value, max: usize) -> Option<usize> {
    budgeted(value.weight(), max, None, |sink| write_value(sink, value)).ok()
}

/// [`encode_within`] and [`encoded_len_within`].
///
/// An output whose length the weight does not settle is measured before it is built, then built at that length, so a
/// refused value never allocates.
fn within(value: &Value, max_bytes: usize, out: Option<&mut Vec<u8>>) -> Result<usize, TooLarge> {
    let max = applied(max_bytes);
    let measure = || budgeted(value.weight(), max, None, |sink| write_value(sink, value));
    match out {
        None => measure(),
        Some(out) => {
            if !bounded_by_weight(value, 0, max) {
                out.reserve_exact(measure()?);
            }
            budgeted(value.weight(), max, Some(out), |sink| write_value(sink, value))
        }
    }
}

/// The length `write` writes, if it is at most `max` bytes (a limit already applied), into `out` when given: refused at
/// once when `floor`, a length the output is never shorter than, is over `max`, and otherwise as soon as a write would
/// pass it, so the buffer never holds more than `max` bytes. The refusal is [`TooLarge`] with `max`.
pub(crate) fn budgeted(
    floor: u64,
    max: usize,
    out: Option<&mut Vec<u8>>,
    write: impl FnOnce(&mut Budget<'_>) -> Result<(), Over>,
) -> Result<usize, TooLarge> {
    let refused = TooLarge { limit: max };
    if floor > length(max) {
        return Err(refused);
    }
    let mut sink = Budget { out, len: 0, max };
    write(&mut sink).map_err(|Over| refused)?;
    Ok(sink.len)
}

/// Where encoded bytes go.
pub(crate) trait Sink {
    type Error;
    fn put(&mut self, bytes: &[u8]) -> Result<(), Self::Error>;
    /// Whether `n` more bytes fit, checked before they are produced.
    fn room(&mut self, n: u64) -> Result<(), Self::Error>;
}

impl Sink for Vec<u8> {
    type Error = Infallible;
    fn put(&mut self, bytes: &[u8]) -> Result<(), Self::Error> {
        self.extend_from_slice(bytes);
        Ok(())
    }
    fn room(&mut self, _: u64) -> Result<(), Self::Error> {
        Ok(())
    }
}

/// The most bytes a [`Staged`] sink holds: the walk's small pieces (heads, keys, limbs) reach the hash this many at a
/// time instead of one call each.
pub const STAGED_BYTES: usize = 1024;

/// Writes into a hash: small pieces are staged in a fixed array and absorbed together; a piece that does not fit goes
/// to the hash in place. It holds at most [`STAGED_BYTES`] of the encoding; call [`Staged::flush`] when done.
pub(crate) struct Staged<'a, H: Hasher> {
    into: &'a mut Hashing<H>,
    buf: [u8; STAGED_BYTES],
    len: usize,
}

impl<'a, H: Hasher> Staged<'a, H> {
    pub(crate) const fn new(into: &'a mut Hashing<H>) -> Self {
        Self { into, buf: [0; STAGED_BYTES], len: 0 }
    }

    /// Absorbs what is staged.
    pub(crate) fn flush(&mut self) {
        if let Some(staged) = self.buf.get(..self.len) {
            self.into.update(staged);
        }
        self.len = 0;
    }
}

impl<H: Hasher> Sink for Staged<'_, H> {
    type Error = Infallible;
    fn put(&mut self, bytes: &[u8]) -> Result<(), Self::Error> {
        let end = self.len.saturating_add(bytes.len());
        if let Some(room) = self.buf.get_mut(self.len..end) {
            room.copy_from_slice(bytes);
            self.len = end;
        } else {
            self.flush();
            if let Some(room) = self.buf.get_mut(..bytes.len()) {
                room.copy_from_slice(bytes);
                self.len = bytes.len();
            } else {
                self.into.update(bytes);
            }
        }
        Ok(())
    }
    fn room(&mut self, _: u64) -> Result<(), Self::Error> {
        Ok(())
    }
}

/// A byte budget, optionally writing: its buffer never grows past `max`, which is at most [`MAX_ENCODED_BYTES`], so
/// every count stays within `usize` on every target.
pub(crate) struct Budget<'a> {
    out: Option<&'a mut Vec<u8>>,
    len: usize,
    max: usize,
}

/// The output would pass the budget.
pub(crate) struct Over;

impl Budget<'_> {
    /// The length after `n` more bytes, if within the budget.
    fn reach(&self, n: u64) -> Result<usize, Over> {
        usize::try_from(n).ok().and_then(|n| self.len.checked_add(n)).filter(|&next| next <= self.max).ok_or(Over)
    }
}

impl Sink for Budget<'_> {
    type Error = Over;
    fn put(&mut self, bytes: &[u8]) -> Result<(), Over> {
        let next = self.reach(length(bytes.len()))?;
        if let Some(out) = self.out.as_deref_mut() {
            if out.capacity() < next {
                let target = next.max(out.capacity().saturating_mul(2)).min(self.max);
                out.reserve_exact(target.saturating_sub(out.len()));
            }
            out.extend_from_slice(bytes);
        }
        self.len = next;
        Ok(())
    }
    fn room(&mut self, n: u64) -> Result<(), Over> {
        self.reach(n).map(|_| ())
    }
}

/// An array or map being written: the elements still to come.
enum Open<'a> {
    Items(core::slice::Iter<'a, Value>),
    Entries(Entries<'a>),
}

/// Never recursive: an explicit stack holds one open container per level of nesting (at most [`MAX_DEPTH`]), and a
/// map's entries come from its own explicit stack. Every node writes its first byte before its children (the budget
/// relies on it).
pub(crate) fn write_value<S: Sink>(out: &mut S, value: &Value) -> Result<(), S::Error> {
    let mut stack: Vec<Open<'_>> = Vec::new();
    let mut next = Some(value);
    loop {
        match next.take() {
            Some(Value::Array(a)) => {
                head(out, MAJOR_ARRAY, length(a.items().len()))?;
                stack.push(Open::Items(a.items().iter()));
            }
            Some(Value::Map(m)) => {
                // entries come in canonical key order
                head(out, MAJOR_MAP, length(m.len()))?;
                stack.push(Open::Entries(m.entries()));
            }
            Some(Value::Null) => out.put(&[0xf6])?,
            Some(Value::Bool(false)) => out.put(&[0xf4])?,
            Some(Value::Bool(true)) => out.put(&[0xf5])?,
            Some(Value::Int(n)) => match n.as_small() {
                Some(small) => write_small(out, small)?,
                None => write_integer(out, n)?,
            },
            Some(Value::Rational(r)) => {
                head(out, MAJOR_TAG, TAG_RATIONAL)?;
                head(out, MAJOR_ARRAY, 2)?;
                write_integer(out, r.numerator())?;
                write_integer(out, r.denominator())?;
            }
            Some(Value::Text(s)) => write_text(out, s)?,
            Some(Value::Bytes(b)) => {
                head(out, MAJOR_BYTES, length(b.len()))?;
                out.put(b)?;
            }
            None => {}
        }
        let Some(open) = stack.last_mut() else {
            return Ok(());
        };
        match open {
            Open::Items(items) => next = items.next(),
            Open::Entries(entries) => {
                if let Some((k, v)) = entries.next() {
                    write_text(out, k)?;
                    next = Some(v);
                }
            }
        }
        if next.is_none() {
            stack.pop();
        }
    }
}

fn write_text<S: Sink>(out: &mut S, s: &str) -> Result<(), S::Error> {
    head(out, MAJOR_TEXT, length(s.len()))?;
    out.put(s.as_bytes())
}

/// A length as a CBOR argument; `usize` is at most 64 bits on every supported target.
pub(crate) fn length(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

/// An integer, without materialising it: CBOR carries `n` for `n >= 0` and `-1 - n` (that is `|n| - 1`) for `n < 0`,
/// read here limb by limb from `|n|`'s own digits, so nothing the size of `n` is allocated.
fn write_integer<S: Sink>(out: &mut S, n: &BigInt) -> Result<(), S::Error> {
    let negative = n.sign() == Sign::Minus;
    let magnitude = n.magnitude();
    // |n| - 1 borrows through |n|'s zero limbs below its lowest non-zero one, which loses 1
    let lowest = if negative { magnitude.trailing_zeros().unwrap_or(0) / 64 } else { 0 };
    let limb = |i: u64, digit: u64| {
        if !negative {
            return digit;
        }
        match i.cmp(&lowest) {
            core::cmp::Ordering::Less => u64::MAX,
            core::cmp::Ordering::Equal => digit.wrapping_sub(1),
            core::cmp::Ordering::Greater => digit,
        }
    };
    let bits = bit_length(n);
    let major = if negative { MAJOR_NEGATIVE } else { MAJOR_UNSIGNED };
    if bits <= 64 {
        return head(out, major, magnitude.iter_u64_digits().next().map_or(0, |d| limb(0, d)));
    }
    let bytes = bits.div_ceil(8);
    let limbs = bits.div_ceil(64);
    head(out, MAJOR_TAG, if negative { TAG_NEGATIVE_BIGNUM } else { TAG_POSITIVE_BIGNUM })?;
    head(out, MAJOR_BYTES, bytes)?;
    out.room(bytes)?;
    // the top limb carries only its significant bytes; a limb above it (|n| = 2^(64k), borrowed to zero) carries none
    let top_bytes = bytes.saturating_sub(limbs.saturating_sub(1).saturating_mul(8));
    let skip = usize::try_from(8u64.saturating_sub(top_bytes)).unwrap_or(0);
    for (i, digit) in magnitude.iter_u64_digits().enumerate().rev() {
        let i = u64::try_from(i).unwrap_or(u64::MAX);
        if i < limbs {
            let from = if i.saturating_add(1) == limbs { skip } else { 0 };
            out.put(limb(i, digit).to_be_bytes().get(from..).unwrap_or(&[]))?;
        }
    }
    Ok(())
}

/// An integer that fits an `i64`, from that value alone, as [`write_integer`] writes it: `n` for `n >= 0` and `-1 - n`
/// (that is `|n| - 1`) for `n < 0`.
fn write_small<S: Sink>(out: &mut S, n: i64) -> Result<(), S::Error> {
    if n < 0 {
        // |n| >= 1 here
        head(out, MAJOR_NEGATIVE, n.unsigned_abs().saturating_sub(1))
    } else {
        head(out, MAJOR_UNSIGNED, n.unsigned_abs())
    }
}

/// The shortest-form initial byte and argument.
fn head<S: Sink>(out: &mut S, major: u8, argument: u64) -> Result<(), S::Error> {
    let mt = major.wrapping_shl(5);
    let [b0, b1, b2, b3, b4, b5, b6, b7] = argument.to_be_bytes();
    if argument < 24 {
        out.put(&[mt | b7])
    } else if argument < 0x100 {
        out.put(&[mt | 0x18, b7])
    } else if argument < 0x1_0000 {
        out.put(&[mt | 0x19, b6, b7])
    } else if argument < 0x1_0000_0000 {
        out.put(&[mt | 0x1a, b4, b5, b6, b7])
    } else {
        out.put(&[mt | 0x1b, b0, b1, b2, b3, b4, b5, b6, b7])
    }
}

// ------------------------------------------------------------------------------------------------ decoding

/// Strictly decodes one canonical value: any other encoding of a value, trailing bytes, or nesting deeper than
/// [`MAX_DEPTH`] is an error. When it succeeds, `encode(&decode(b)?) == b`.
pub fn decode(bytes: &[u8]) -> Result<Value, CanonicalError> {
    decode_with_limit(bytes, MAX_DEPTH)
}

/// [`decode`] with a lower nesting limit (it never exceeds [`MAX_DEPTH`]). The decoder keeps its own frame stack,
/// so input of any nesting is a typed error, never a stack overflow.
pub fn decode_with_limit(bytes: &[u8], max_depth: usize) -> Result<Value, CanonicalError> {
    metering::unlimited(decode_with(bytes, max_depth, &Rational::new, &magnitude, &mut Unlimited))
}

/// [`decode_with_limit`], taking each non-integer rational's charge ([`InputCharge::Rational`]) from `allowance` once
/// its shape is checked and before its gcd: the first charge it refuses stops the read there (docs/specs/jlvm.md
/// section 7, "Inputs and results").
///
/// # Errors
/// The bytes are refused ([`Stopped::Refused`]), or a charge is ([`Stopped::Exhausted`]).
pub fn decode_metered<A: Allowance>(
    bytes: &[u8],
    max_depth: usize,
    allowance: &mut A,
) -> Result<Value, Stopped<A::Stop>> {
    decode_with(bytes, max_depth, &Rational::new, &magnitude, allowance)
}

/// What builds a decoded rational from parts within [`MAX_RATIONAL_BITS`]: [`Rational::new`], which runs the one gcd
/// that checks lowest terms. A test passes one that counts its calls and the widths it sees.
type Reduce<'a> = &'a dyn Fn(BigInt, BigInt) -> Option<Rational>;

/// What builds a bignum's magnitude from its bytes, once their form and width are checked: [`magnitude`]. A test passes
/// one that counts its calls.
type Magnitude<'a> = &'a dyn Fn(&[u8]) -> BigInt;

/// A bignum's magnitude: its big-endian bytes.
fn magnitude(b: &[u8]) -> BigInt {
    BigInt::from_bytes_be(Sign::Plus, b)
}

/// [`decode_metered`], building rationals with `reduce` and bignums' magnitudes with `magnitude`.
fn decode_with<S>(
    bytes: &[u8],
    max_depth: usize,
    reduce: Reduce<'_>,
    magnitude: Magnitude<'_>,
    allowance: &mut dyn Allowance<Stop = S>,
) -> Result<Value, Stopped<S>> {
    Decoder { input: bytes, max_depth: max_depth.min(MAX_DEPTH), stack: Vec::new(), reduce, magnitude, allowance }.run()
}

/// The Java `bitLength` of a bignum's integer from its magnitude's bytes, `b[0]` non-zero: 8 bits per byte after the
/// first, and the first byte's own. `m` and `-1 - m` have the same `bitLength`, so it holds for either tag.
fn magnitude_bits(b: &[u8]) -> u64 {
    let rest = u64::try_from(b.len().saturating_sub(1)).unwrap_or(u64::MAX).saturating_mul(8);
    let first = b.first().map_or(0, |&f| u64::from(u8::BITS.saturating_sub(f.leading_zeros())));
    rest.saturating_add(first)
}

struct Head {
    major: u8,
    argument: u64,
    end: usize,
}

enum Item {
    Scalar(Value),
    /// A rational whose shape is checked, not yet its lowest terms: its parts, their encoded widths
    /// ([`InputCharge::Rational`]), and where it starts.
    Fraction {
        numerator: Part,
        denominator: Part,
        pos: usize,
    },
    OpenArray(u64),
    OpenMap(u64),
}

/// A rational's numerator or denominator and its encoded width.
struct Part {
    value: BigInt,
    width: u64,
}

/// A key read, waiting for its value: the key and the span of its encoding.
struct PendingKey {
    key: Text,
    start: usize,
    end: usize,
}

enum Frame {
    Array { remaining: u64, items: Vec<Value> },
    Map { remaining: u64, entries: Vec<(Text, Value)>, last_key: Option<(usize, usize)>, pending: Option<PendingKey> },
}

struct Decoder<'a, S> {
    input: &'a [u8],
    max_depth: usize,
    stack: Vec<Frame>,
    reduce: Reduce<'a>,
    magnitude: Magnitude<'a>,
    allowance: &'a mut dyn Allowance<Stop = S>,
}

/// What to do after a value is complete: read the next item at an offset, or finish.
enum Next {
    Read(usize),
    Done(Value),
}

impl<S> Decoder<'_, S> {
    fn run(mut self) -> Result<Value, Stopped<S>> {
        let mut pos = 0;
        loop {
            let (item, end) = self.read_item(pos)?;
            let value = match item {
                Item::Scalar(v) => v,
                Item::Fraction { numerator, denominator, pos: at } => {
                    // the charge before the gcd, and the gcd's refusal after it (docs/specs/jlvm.md section 7)
                    self.allowance
                        .take(InputCharge::Rational {
                            numerator_width: numerator.width,
                            denominator_width: denominator.width,
                        })
                        .map_err(Stopped::Exhausted)?;
                    (self.reduce)(numerator.value, denominator.value).map(Value::Rational).ok_or(
                        CanonicalError::NonCanonical {
                            offset: size(at),
                            reason: NonCanonicalReason::RationalNotReduced,
                        },
                    )?
                }
                _ if self.stack.len() >= self.max_depth => {
                    return Err(CanonicalError::DepthExceeded { limit: size(self.max_depth) }.into());
                }
                Item::OpenArray(0) => Value::Array(Array::new(Vec::new())?),
                Item::OpenMap(0) => Value::Map(Map::from_sorted(Vec::new())?),
                Item::OpenArray(n) => {
                    self.stack.push(Frame::Array { remaining: n, items: Vec::new() });
                    pos = end;
                    continue;
                }
                Item::OpenMap(n) => {
                    self.stack.push(Frame::Map { remaining: n, entries: Vec::new(), last_key: None, pending: None });
                    pos = end;
                    continue;
                }
            };
            match self.deliver(value, pos, end)? {
                Next::Read(next) => pos = next,
                Next::Done(v) => return Ok(v),
            }
        }
    }

    /// Hands a complete value (encoded at `start..end`) to the enclosing frame, closing every frame it completes.
    fn deliver(&mut self, mut value: Value, mut start: usize, end: usize) -> Result<Next, CanonicalError> {
        loop {
            let Some(frame) = self.stack.last_mut() else {
                return if end == self.input.len() {
                    Ok(Next::Done(value))
                } else {
                    Err(CanonicalError::TrailingBytes { offset: size(end) })
                };
            };
            let complete = match frame {
                Frame::Array { remaining, items } => {
                    items.push(value);
                    *remaining = remaining.saturating_sub(1);
                    *remaining == 0
                }
                Frame::Map { pending: pending @ None, last_key, .. } => {
                    let Value::Text(key) = value else {
                        return Err(CanonicalError::Unsupported {
                            offset: size(start),
                            item: UnsupportedItem::NonTextKey,
                        });
                    };
                    let ordered = last_key.is_none_or(|(ls, le)| self.input.get(ls..le) < self.input.get(start..end));
                    if !ordered {
                        return Err(CanonicalError::NonCanonical {
                            offset: size(start),
                            reason: NonCanonicalReason::KeyOrder,
                        });
                    }
                    *pending = Some(PendingKey { key, start, end });
                    return Ok(Next::Read(end));
                }
                Frame::Map { remaining, entries, last_key, pending } => {
                    if value == Value::Null {
                        return Err(CanonicalError::NonCanonical {
                            offset: size(start),
                            reason: NonCanonicalReason::NullMapValue,
                        });
                    }
                    if let Some(k) = pending.take() {
                        *last_key = Some((k.start, k.end));
                        entries.push((k.key, value));
                    }
                    *remaining = remaining.saturating_sub(1);
                    *remaining == 0
                }
            };
            if !complete {
                return Ok(Next::Read(end));
            }
            value = match self.stack.pop() {
                Some(Frame::Array { items, .. }) => Value::Array(Array::new(items)?),
                Some(Frame::Map { entries, .. }) => Value::Map(Map::from_sorted(entries)?),
                None => return Err(CanonicalError::UnexpectedEnd { offset: size(end) }),
            };
            // the start of a closed container is not tracked; only a key's start is ever used, and a container
            // delivered as a key is rejected before its offset matters
            start = end;
        }
    }

    fn read_item(&self, pos: usize) -> Result<(Item, usize), CanonicalError> {
        let Head { major, argument, end } = self.read_head(pos)?;
        match major {
            MAJOR_UNSIGNED => Ok((Item::Scalar(Value::int(argument)), end)),
            MAJOR_NEGATIVE => Ok((Item::Scalar(Value::int((-1i128).saturating_sub(i128::from(argument)))), end)),
            MAJOR_BYTES => self.span(end, argument).map(|(b, e)| (Item::Scalar(Value::bytes(b)), e)),
            MAJOR_TEXT => {
                let (b, e) = self.span(end, argument)?;
                let text = core::str::from_utf8(b).map_err(|_| CanonicalError::InvalidUtf8 { offset: size(end) })?;
                Ok((Item::Scalar(Value::text(text)), e))
            }
            MAJOR_ARRAY => self.count(end, argument, 1).map(|n| (Item::OpenArray(n), end)),
            MAJOR_MAP => self.count(end, argument, 2).map(|n| (Item::OpenMap(n), end)),
            MAJOR_TAG => self.read_tagged(pos, argument, end),
            _ => match argument {
                20 => Ok((Item::Scalar(Value::Bool(false)), end)),
                21 => Ok((Item::Scalar(Value::Bool(true)), end)),
                22 => Ok((Item::Scalar(Value::Null), end)),
                s => Err(CanonicalError::Unsupported {
                    offset: size(pos),
                    item: UnsupportedItem::SimpleValue { value: u32::try_from(s).unwrap_or(u32::MAX) },
                }),
            },
        }
    }

    fn read_head(&self, pos: usize) -> Result<Head, CanonicalError> {
        let initial = *self.input.get(pos).ok_or(CanonicalError::UnexpectedEnd { offset: size(pos) })?;
        let (major, info) = (initial >> 5, initial & 0x1f);
        let next = pos.saturating_add(1);
        let sized = |len: u64, minimum: u64| -> Result<Head, CanonicalError> {
            let (b, end) = self.span(next, len)?;
            let argument = b.iter().fold(0u64, |acc, &x| acc.wrapping_shl(8) | u64::from(x));
            if argument < minimum {
                Err(CanonicalError::NonCanonical { offset: size(pos), reason: NonCanonicalReason::NonShortestArgument })
            } else {
                Ok(Head { major, argument, end })
            }
        };
        if info < 24 {
            Ok(Head { major, argument: u64::from(info), end: next })
        } else if major == MAJOR_SIMPLE {
            Err(CanonicalError::Unsupported {
                offset: size(pos),
                item: UnsupportedItem::FloatOrSimple { info: u32::from(info) },
            })
        } else {
            match info {
                24 => sized(1, 24),
                25 => sized(2, 0x100),
                26 => sized(4, 0x1_0000),
                27 => sized(8, 0x1_0000_0000),
                31 => Err(CanonicalError::Unsupported { offset: size(pos), item: UnsupportedItem::IndefiniteLength }),
                _ => Err(CanonicalError::Unsupported {
                    offset: size(pos),
                    item: UnsupportedItem::ReservedInfo { info: u32::from(info) },
                }),
            }
        }
    }

    fn read_tagged(&self, pos: usize, tag: u64, end: usize) -> Result<(Item, usize), CanonicalError> {
        match tag {
            TAG_POSITIVE_BIGNUM | TAG_NEGATIVE_BIGNUM => {
                let too_wide = CanonicalError::IntegerTooWide { limit: MAX_INTEGER_BITS };
                let (n, e) = self.read_bignum(pos, tag, end, MAX_INTEGER_BITS, too_wide)?;
                Ok((Item::Scalar(Value::integer(n)?), e))
            }
            TAG_RATIONAL => self.read_rational(pos, end),
            _ => Err(CanonicalError::Unsupported { offset: size(pos), item: UnsupportedItem::Tag { tag } }),
        }
    }

    /// A bignum's integer, in order: a byte string (`NonCanonical`), present in full (`UnexpectedEnd`), in canonical
    /// form (`NonCanonical`), and at most `limit` wide (`too_wide`), all before the integer is built.
    fn read_bignum(
        &self,
        pos: usize,
        tag: u64,
        end: usize,
        limit: u64,
        too_wide: CanonicalError,
    ) -> Result<(BigInt, usize), CanonicalError> {
        let body = self.read_head(end)?;
        if body.major != MAJOR_BYTES {
            return Err(CanonicalError::NonCanonical { offset: size(pos), reason: NonCanonicalReason::BignumNotBytes });
        }
        let (b, e) = self.span(body.end, body.argument)?;
        if b.first().is_none_or(|&first| first == 0) {
            Err(CanonicalError::NonCanonical { offset: size(pos), reason: NonCanonicalReason::BignumLeadingZero })
        } else if b.len() <= 8 {
            Err(CanonicalError::NonCanonical { offset: size(pos), reason: NonCanonicalReason::BignumInRange })
        } else if magnitude_bits(b) > limit {
            Err(too_wide)
        } else {
            let magnitude = (self.magnitude)(b);
            Ok((if tag == TAG_POSITIVE_BIGNUM { magnitude } else { -magnitude - BigInt::one() }, e))
        }
    }

    /// In order: the pair, the numerator and its width, the denominator and its width, the denominator's range
    /// (docs/specs/conformance.md section 5). Lowest terms, the one gcd, is checked by the caller, after the
    /// rational's charge.
    fn read_rational(&self, pos: usize, end: usize) -> Result<(Item, usize), CanonicalError> {
        let non_canonical = |reason| CanonicalError::NonCanonical { offset: size(pos), reason };
        let pair = self.read_head(end)?;
        if pair.major != MAJOR_ARRAY || pair.argument != 2 {
            return Err(non_canonical(NonCanonicalReason::RationalNotPair));
        }
        let (numerator, after_numerator) = self.read_part(pair.end)?;
        let (denominator, after) = self.read_part(after_numerator)?;
        if denominator.value < BigInt::from(2) {
            return Err(non_canonical(NonCanonicalReason::RationalDenominator));
        }
        Ok((Item::Fraction { numerator, denominator, pos }, after))
    }

    /// A rational's numerator or denominator, refused when wider than [`MAX_RATIONAL_BITS`]: a bignum's width is
    /// checked from its length, before it is built and before any gcd, so a wide part costs no more than reading it.
    /// Its encoded width is the head argument's for a part in its head, the payload's for a bignum.
    fn read_part(&self, pos: usize) -> Result<(Part, usize), CanonicalError> {
        let Head { major, argument, end } = self.read_head(pos)?;
        let head = length(end.saturating_sub(pos).saturating_sub(1));
        match (major, argument) {
            (MAJOR_UNSIGNED, n) => Ok((Part { value: BigInt::from(n), width: head }, end)),
            (MAJOR_NEGATIVE, n) => Ok((Part { value: -BigInt::from(n) - BigInt::one(), width: head }, end)),
            (MAJOR_TAG, t @ (TAG_POSITIVE_BIGNUM | TAG_NEGATIVE_BIGNUM)) => {
                let too_wide = CanonicalError::RationalTooWide { limit: MAX_RATIONAL_BITS };
                self.read_bignum(pos, t, end, MAX_RATIONAL_BITS, too_wide)
                    .map(|(value, e)| (Part { width: metering::part_width(&value), value }, e))
            }
            _ => {
                Err(CanonicalError::NonCanonical { offset: size(pos), reason: NonCanonicalReason::RationalNotInteger })
            }
        }
    }

    /// `len` bytes from `pos`, and the offset after them.
    fn span(&self, pos: usize, len: u64) -> Result<(&[u8], usize), CanonicalError> {
        let truncated = CanonicalError::UnexpectedEnd { offset: size(pos) };
        let available = self.input.len().saturating_sub(pos);
        let len = usize::try_from(len).ok().filter(|&l| l <= available).ok_or_else(|| truncated.clone())?;
        let end = pos.saturating_add(len);
        self.input.get(pos..end).map(|b| (b, end)).ok_or(truncated)
    }

    /// Every element needs at least one byte, so a count beyond the remaining input is truncated, not allocated.
    fn count(&self, pos: usize, n: u64, per_entry: u64) -> Result<u64, CanonicalError> {
        let available = length(self.input.len().saturating_sub(pos));
        if n > available.checked_div(per_entry).unwrap_or(0) {
            Err(CanonicalError::UnexpectedEnd { offset: size(pos) })
        } else {
            Ok(n)
        }
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;
    use alloc::vec::Vec;
    use core::cell::Cell;

    use num_bigint::BigInt;
    use num_traits::One;

    use super::{
        MAX_INTEGER_BITS, MAX_RATIONAL_BITS, Rational, TooLarge, Value, decode, decode_with, encode, within,
        write_integer, write_small,
    };
    use crate::error::{CanonicalError, NonCanonicalReason};
    use crate::value::{IntegerTooWide, MAX_DEPTH, NumberError, bit_length};

    /// The consecutive Jacobsthal numbers `(J(k + 1), J(k))`, `J(k + 1) = J(k) + 2 J(k - 1)`, with `J(k + 1)` exactly
    /// `bits` wide: coprime, and a worst case of the binary gcd for their width, since each of its iterations
    /// subtracts, shifts out one bit and leaves the pair before. (Fibonacci neighbours, Euclid's worst case, take about
    /// 0.7 times as long.)
    fn jacobsthal(bits: u64) -> (BigInt, BigInt) {
        let (mut a, mut b) = (BigInt::one(), BigInt::one());
        while (&a * 2u8 + &b).bits() <= bits {
            let next = &a * 2u8 + &b;
            a = core::mem::replace(&mut b, next);
        }
        (b, a)
    }

    fn rational(n: &BigInt, d: &BigInt) -> Value {
        let v = Value::number(n, d).unwrap();
        assert!(matches!(v, Value::Rational(_)), "{} / {} bits is a rational", bit_length(n), bit_length(d));
        v
    }

    /// Decodes `bytes` through a [`Rational::new`] that counts its calls (each one gcd) and the widest part it was given.
    fn counted(bytes: &[u8]) -> (Result<Value, CanonicalError>, usize, u64) {
        let (calls, widest) = (Cell::new(0usize), Cell::new(0u64));
        let reduce = |n: BigInt, d: BigInt| {
            calls.set(calls.get().saturating_add(1));
            widest.set(widest.get().max(bit_length(&n)).max(bit_length(&d)));
            Rational::new(n, d)
        };
        let decoded = crate::metering::unlimited(decode_with(
            bytes,
            MAX_DEPTH,
            &reduce,
            &super::magnitude,
            &mut crate::metering::Unlimited,
        ));
        (decoded, calls.get(), widest.get())
    }

    fn too_wide() -> Result<Value, CanonicalError> {
        Err(CanonicalError::RationalTooWide { limit: MAX_RATIONAL_BITS })
    }

    /// No rational is built that a decoder refuses: every constructor checks the width, after reducing.
    #[test]
    fn constructors_refuse_what_decoding_refuses() {
        let edge = BigInt::one() << MAX_RATIONAL_BITS;
        let three = BigInt::from(3u8);
        assert_eq!(
            Value::number(&edge, &three),
            Err(crate::value::NumberError::RationalTooWide { limit: MAX_RATIONAL_BITS })
        );
        assert_eq!(
            Value::number(&three, &edge),
            Err(crate::value::NumberError::RationalTooWide { limit: MAX_RATIONAL_BITS })
        );
        assert_eq!(Rational::new(edge.clone(), three.clone()), None);
        // reduced first: (2^33220 / 6) is 2^33219 / 3, still too wide; 2^33220 / 2^33219 is the integer 2
        assert_eq!(
            Value::number(&(&edge * 2u8), &(&three * 2u8)),
            Err(crate::value::NumberError::RationalTooWide { limit: MAX_RATIONAL_BITS })
        );
        assert_eq!(Value::number(&(&edge * 2u8), &edge), Ok(Value::int(2u8)));
        // an integer is bounded too (MAX_INTEGER_BITS), and checked after reducing
        assert_eq!(
            Value::number(&(&edge * &edge), &BigInt::one()),
            Err(NumberError::IntegerTooWide { limit: MAX_INTEGER_BITS })
        );
        let at_bound = rational(&(&edge - BigInt::one()), &BigInt::from(2u8));
        assert_eq!(decode(&encode(&at_bound).unwrap()), Ok(at_bound));
    }

    /// An integer that fits an `i64` is written from its cached value, exactly as the general writer writes it: at every
    /// head width, either side of each width's edge, and at both ends of the range. Past them the general writer takes
    /// over, and the edges' encodings are exactly these bytes, whichever way the integer was built.
    #[test]
    fn integers_are_written_alike_either_side_of_the_cache() {
        let edges = [0i64, 23, 24, 255, 256, 65_535, 65_536, 4_294_967_295, 4_294_967_296, i64::MAX];
        let near: Vec<i64> = edges
            .iter()
            .flat_map(|e| [*e, e.saturating_sub(1), e.saturating_add(1)])
            .flat_map(|n| [n, n.saturating_neg(), n.saturating_neg().saturating_sub(1)])
            .collect();
        assert_eq!(near.len(), 90);
        assert!(near.contains(&i64::MIN), "the least i64");
        for n in near {
            let (mut small, mut general) = (Vec::new(), Vec::new());
            let (Ok(()), Ok(())) = (write_small(&mut small, n), write_integer(&mut general, &BigInt::from(n)));
            assert_eq!(small, general, "{n}");
        }
        let max = [0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff];
        let over = [0x80, 0, 0, 0, 0, 0, 0, 0];
        for (n, initial, argument) in [
            (BigInt::from(i64::MAX), 0x1b, max),
            (BigInt::from(i64::MIN), 0x3b, max),
            (BigInt::from(i64::MAX) + 1, 0x1b, over),
            (BigInt::from(i64::MIN) - 1, 0x3b, over),
        ] {
            let expected: Vec<u8> = core::iter::once(initial).chain(argument).collect();
            assert_eq!(encode(&Value::integer(n.clone()).unwrap()).unwrap(), expected, "{n}");
            assert_eq!(encode(&decode(&expected).unwrap()).unwrap(), expected, "{n} decoded");
            if let Ok(small) = i64::try_from(&n) {
                assert_eq!(encode(&Value::int(small)).unwrap(), expected, "{n} from a primitive");
            }
        }
    }

    /// The bound is the widest bit length whose every integer has at most `MAX_DIGITS` digits: `2^b < 10^digits`.
    #[test]
    fn the_rational_bound_is_the_widest_within_the_digit_bound() {
        let ten_to_the_bound = num_traits::pow(BigInt::from(10u8), crate::json::MAX_DIGITS);
        assert_eq!(bit_length(&ten_to_the_bound), MAX_RATIONAL_BITS + 1);
        assert!((BigInt::one() << MAX_RATIONAL_BITS) < ten_to_the_bound);
    }

    /// Decoding `k` maximal rationals, of the pair the binary gcd takes longest on, runs exactly `k` gcds, each of parts
    /// within the bound: its work is at most `k` gcds of [`MAX_RATIONAL_BITS`]-bit numbers, linear in the input (each
    /// takes over 8 KiB). A wider part is refused before any gcd.
    #[test]
    fn decoding_a_rational_runs_one_gcd_of_bounded_parts() {
        let (n, d) = jacobsthal(MAX_RATIONAL_BITS);
        assert_eq!((bit_length(&n), bit_length(&d)), (MAX_RATIONAL_BITS, MAX_RATIONAL_BITS - 1));
        let k = 8;
        let maximal = Value::array((0..k).map(|_| rational(&n, &d)).collect()).unwrap();
        let bytes = encode(&maximal).unwrap();
        let (decoded, calls, widest) = counted(&bytes);
        assert_eq!(decoded.as_ref().ok(), Some(&maximal), "maximal rationals decode");
        assert_eq!(calls, k, "one gcd per rational");
        assert_eq!(widest, MAX_RATIONAL_BITS, "of parts within the bound");
        assert!(bytes.len() > k * 8300, "each takes {} bytes", bytes.len() / k);

        // one bit wider, numerator or denominator, and not in lowest terms either: refused with no gcd
        let wide = BigInt::one() << MAX_RATIONAL_BITS;
        let two = BigInt::from(2u8);
        for (numerator, denominator) in [
            (&wide * &two, &wide + &two),
            (two.clone(), &wide * &two),
            (-(&wide) - BigInt::one(), two.clone()),
            (BigInt::one(), -(&wide) * &two),
        ] {
            let bytes = rational_bytes(&numerator, &denominator);
            let (decoded, calls, _) = counted(&bytes);
            assert_eq!(decoded, too_wide(), "{} / {} bits", bit_length(&numerator), bit_length(&denominator));
            assert_eq!(calls, 0, "no gcd");
        }
    }

    /// Decodes `bytes` through a magnitude builder that counts its calls and the widest magnitude it built, in bytes.
    fn counted_magnitudes(bytes: &[u8]) -> (Result<Value, CanonicalError>, usize, usize) {
        let (calls, widest) = (Cell::new(0usize), Cell::new(0usize));
        let magnitude = |b: &[u8]| {
            calls.set(calls.get().saturating_add(1));
            widest.set(widest.get().max(b.len()));
            super::magnitude(b)
        };
        let decoded = crate::metering::unlimited(decode_with(
            bytes,
            MAX_DEPTH,
            &Rational::new,
            &magnitude,
            &mut crate::metering::Unlimited,
        ));
        (decoded, calls.get(), widest.get())
    }

    /// The CBOR of the integer `n` in canonical form, whatever its width.
    fn integer_bytes(n: &BigInt) -> Vec<u8> {
        let mut out = Vec::new();
        super::write_integer(&mut out, n).unwrap();
        out
    }

    fn integer_too_wide() -> Result<Value, CanonicalError> {
        Err(CanonicalError::IntegerTooWide { limit: MAX_INTEGER_BITS })
    }

    /// An integer is at most [`MAX_INTEGER_BITS`] wide, in Java `bitLength`, for either sign: the only constructor of a
    /// wider one checks it, and so does every number built from parts.
    #[test]
    fn the_integer_bound_holds_in_the_value_model_for_either_sign() {
        let edge = BigInt::one() << MAX_INTEGER_BITS;
        assert_eq!(MAX_INTEGER_BITS, MAX_RATIONAL_BITS);
        for n in [&edge - BigInt::one(), -(&edge)] {
            assert_eq!(Value::integer(n.clone()).map(|v| v.weight()), Ok(520), "{} bits", bit_length(&n));
        }
        for n in [edge.clone(), -(&edge) - BigInt::one()] {
            assert_eq!(Value::integer(n.clone()), Err(IntegerTooWide), "{} bits", bit_length(&n));
            assert_eq!(
                Value::number(&(&n * 3u8), &BigInt::from(3u8)),
                Err(NumberError::IntegerTooWide { limit: MAX_INTEGER_BITS })
            );
        }
        assert_eq!(CanonicalError::from(IntegerTooWide), CanonicalError::IntegerTooWide { limit: 33_219 });
        assert_eq!(Value::int(i128::MIN).weight(), 2);
    }

    /// A bignum one bit too wide is refused from its length, for either tag, before its magnitude is built; `k` of the
    /// widest build exactly `k` magnitudes, of 4153 bytes each.
    #[test]
    fn decoding_refuses_a_wide_bignum_before_building_it() {
        let edge = BigInt::one() << MAX_INTEGER_BITS;
        for n in [edge.clone(), -(&edge) - BigInt::one(), &edge * 255u8] {
            let (decoded, calls, _) = counted_magnitudes(&integer_bytes(&n));
            assert_eq!(decoded, integer_too_wide(), "{} bits", bit_length(&n));
            assert_eq!(calls, 0, "{} bits built a magnitude", bit_length(&n));
        }
        let widest = [&edge - BigInt::one(), -(&edge)].map(|n| Value::integer(n).unwrap());
        let array = Value::array([widest.clone(), widest].concat()).unwrap();
        let (decoded, calls, bytes) = counted_magnitudes(&encode(&array).unwrap());
        assert_eq!(decoded, Ok(array));
        assert_eq!((calls, bytes), (4, 4153));
        // a rational part too wide is RationalTooWide, refused from its length too
        let mut part = vec![0xd8, 0x1e, 0x82];
        part.extend(integer_bytes(&edge));
        part.push(0x03);
        assert_eq!(counted_magnitudes(&part).0, too_wide());
        assert_eq!(counted_magnitudes(&part).1, 0);
    }

    /// A bignum's form, and that it is present in full, are checked before its width.
    #[test]
    fn a_bignum_is_checked_for_form_and_length_before_width() {
        let mut leading_zero = vec![0xc2, 0x59, 0x10, 0x3a, 0x00];
        leading_zero.extend(core::iter::repeat_n(0xff, 4153));
        assert!(matches!(
            decode(&leading_zero),
            Err(CanonicalError::NonCanonical { reason: NonCanonicalReason::BignumLeadingZero, .. })
        ));
        let truncated = [0xc3, 0x5a, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff];
        assert!(matches!(decode(&truncated), Err(CanonicalError::UnexpectedEnd { .. })));
        // 4153 bytes, the first 0x07: 33219 bits, -2^33219; the first 0x08: 33220
        let mut widest = vec![0xc3, 0x59, 0x10, 0x39, 0x07];
        widest.extend(core::iter::repeat_n(0xff, 4152));
        assert_eq!(decode(&widest), Value::integer(-(BigInt::one() << MAX_INTEGER_BITS)).map_err(CanonicalError::from));
        let mut past = vec![0xc3, 0x59, 0x10, 0x39, 0x08];
        past.extend(core::iter::repeat_n(0x00, 4152));
        assert_eq!(decode(&past), integer_too_wide());
    }

    /// Tag 30 around `[n, d]`, whatever `n` and `d` are.
    fn rational_bytes(n: &BigInt, d: &BigInt) -> Vec<u8> {
        let mut out = vec![0xd8, 0x1e, 0x82];
        super::write_integer(&mut out, n).unwrap();
        super::write_integer(&mut out, d).unwrap();
        out
    }

    #[test]
    fn the_bound_is_on_java_bit_length_for_either_sign() {
        let edge = BigInt::one() << MAX_RATIONAL_BITS;
        let (two, three) = (BigInt::from(2u8), BigInt::from(3u8));
        // 2^33219 - 1 and -2^33219 are 33219 bits wide; 2^33219 and -2^33219 - 1 are 33220
        for (n, d) in
            [(&edge - BigInt::one(), two.clone()), (-(&edge), three.clone()), (two.clone(), &edge - BigInt::one())]
        {
            assert_eq!(
                decode(&rational_bytes(&n, &d)),
                Ok(rational(&n, &d)),
                "{} / {} bits",
                bit_length(&n),
                bit_length(&d)
            );
        }
        for (n, d) in
            [(edge.clone(), three.clone()), (-(&edge) - BigInt::one(), three.clone()), (three.clone(), edge.clone())]
        {
            assert_eq!(decode(&rational_bytes(&n, &d)), too_wide(), "{} / {} bits", bit_length(&n), bit_length(&d));
        }
    }

    #[test]
    fn a_wide_numerator_is_refused_before_the_denominator_is_read() {
        let mut bytes = vec![0xd8, 0x1e, 0x82];
        super::write_integer(&mut bytes, &(BigInt::one() << MAX_RATIONAL_BITS)).unwrap();
        bytes.extend_from_slice(&[0x61, 0x61]);
        assert_eq!(decode(&bytes), too_wide());
        // within the bound, the same denominator is not an integer
        let mut narrow = vec![0xd8, 0x1e, 0x82, 0x01, 0x61, 0x61];
        assert!(matches!(
            decode(&narrow),
            Err(CanonicalError::NonCanonical { reason: NonCanonicalReason::RationalNotInteger, .. })
        ));
        narrow.truncate(4);
        assert!(matches!(decode(&narrow), Err(CanonicalError::UnexpectedEnd { .. })));
    }

    fn doubled(leaf: Value, k: usize) -> Value {
        (0..k).fold(leaf, |v, _| Value::array(vec![v.clone(), v]).unwrap())
    }

    /// The ceiling: past it, every form refuses with it as the limit, a larger limit included, from the weight alone
    /// when the weight is over; below it, a limit is exact and the buffer stays within it.
    #[test]
    fn the_ceiling_bounds_every_limit_and_the_forms_without_one() {
        use crate::hash::{Hashing, Sha256};
        let ceiling = TooLarge { limit: super::MAX_ENCODED_BYTES };
        // 2^32 - 1 nodes of null encode in 2^33 - 1 bytes: past the ceiling, refused by weight alone
        let nulls = doubled(Value::Null, 32);
        assert_eq!(super::encode(&nulls), Err(ceiling));
        assert_eq!(super::encode_within(&nulls, usize::MAX), Err(ceiling), "a limit past the ceiling is the ceiling");
        assert_eq!(super::encoded_len_within(&nulls, super::MAX_ENCODED_BYTES + 1), Err(ceiling));
        assert_eq!(super::encode_into(&mut Hashing::<Sha256>::new(), &nulls), Err(ceiling));
        // u64::MAX weighs 2 in 9 bytes: 383 weight, 1279 bytes, so measured between the weight and the limit
        let ints = doubled(Value::int(u64::MAX), 7);
        assert_eq!(ints.weight(), 383);
        assert_eq!(super::encode(&ints).map(|e| e.len()), Ok(1279));
        assert_eq!(super::encoded_len_within(&ints, 1000), Err(TooLarge { limit: 1000 }), "past the limit");
        let mut out = vec![];
        assert_eq!(within(&ints, 1000, Some(&mut out)).map(|_| ()), Err(TooLarge { limit: 1000 }));
        assert!(out.capacity() <= 1000, "the buffer stays within the budget");
        assert_eq!(super::encoded_len_within(&ints, 1278), Err(TooLarge { limit: 1278 }), "one byte under");
        assert_eq!(super::encoded_len_within(&ints, 1279), Ok(1279), "at its length");
        assert_eq!(super::encoded_len_within(&ints, usize::MAX), Ok(1279), "a limit past the ceiling");
        // the hashing path refuses before it absorbs a byte: the hash is unchanged by a refusal
        let mut h = Hashing::<Sha256>::new();
        assert_eq!(super::encode_into_within(&mut h, &ints, 1278), Err(TooLarge { limit: 1278 }));
        assert_eq!(h.finish(), Hashing::<Sha256>::new().finish(), "nothing absorbed");
    }

    /// What the walk hands a sink: how many bytes, and the longest piece it made itself (a head, or an integer's
    /// limb). Any other piece must be a text or byte string of the value, lent in place.
    struct Pieces<'v> {
        total: usize,
        longest_made: usize,
        lent: &'v [&'v [u8]],
    }

    impl super::Sink for Pieces<'_> {
        type Error = core::convert::Infallible;
        fn put(&mut self, bytes: &[u8]) -> Result<(), Self::Error> {
            self.total = self.total.saturating_add(bytes.len());
            // only a long piece is looked up among the lent ones: the bound is on those
            let long = bytes.len() > 9;
            if long && !self.lent.iter().any(|l| core::ptr::eq(l.as_ptr(), bytes.as_ptr()) && l.len() == bytes.len()) {
                self.longest_made = self.longest_made.max(bytes.len());
            }
            Ok(())
        }
        fn room(&mut self, _: u64) -> Result<(), Self::Error> {
            Ok(())
        }
    }

    /// The pieces of `value`'s encoding: (total, longest piece made by the walk rather than lent from the value).
    fn pieces(value: &Value, lent: &[&[u8]]) -> (usize, usize) {
        let mut p = Pieces { total: 0, longest_made: 0, lent };
        match super::write_value(&mut p, value) {
            Ok(()) => (p.total, p.longest_made),
            Err(never) => match never {},
        }
    }

    /// The streamed hashing path holds no part of the encoding: whatever the value's size, every piece the walk makes
    /// is at most 9 bytes (a head or a limb), and text and byte strings are lent from the value, never copied. The
    /// hashing sink then stages at most [`super::STAGED_BYTES`] and the hash a block, so memory is independent of the
    /// encoding's length.
    #[test]
    fn the_hashing_path_buffers_nothing_proportional_to_the_value() {
        use alloc::vec::Vec;
        use num_bigint::BigInt;
        for n in [10usize, 1_000, 100_000] {
            let wide = Value::array((0..n).map(|i| Value::int(u64::try_from(i).unwrap() << 40)).collect()).unwrap();
            let keyed =
                Value::map((0..n).map(|i| (alloc::format!("k{i}"), Value::Bool(i % 2 == 0))).collect::<Vec<_>>())
                    .unwrap();
            let big = Value::integer(BigInt::from(1) << (n * 8).min(33_000)).unwrap();
            let text = Value::text("é".repeat(n));
            let bytes = Value::bytes(vec![0x5a; n]);
            let lent_text = [text.as_str().unwrap().as_bytes()];
            let lent_bytes = [bytes.as_bytes().unwrap()];
            let Value::Map(m) = &keyed else { panic!("a map") };
            let lent_keys: Vec<&[u8]> = m.keys().map(|k| k.as_str().as_bytes()).collect();
            for (name, v, lent) in [
                ("wide", &wide, &[][..]),
                ("keyed", &keyed, &lent_keys[..]),
                ("big", &big, &[][..]),
                ("text", &text, &lent_text[..]),
                ("bytes", &bytes, &lent_bytes[..]),
            ] {
                let (total, longest_made) = pieces(v, lent);
                assert_eq!(Ok(total), super::encode(v).map(|e| e.len()), "{name} of {n}: every byte, once");
                assert!(longest_made <= 9, "{name} of {n}: the walk made a piece of {longest_made} bytes");
            }
        }
    }
}
