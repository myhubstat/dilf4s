//! The JSON mapping (docs/specs/canonical-encoding.md section 3).
//!
//! [`parse`] is a strict RFC 8259 parser that reads numbers exactly from their source text (never through a float),
//! rejects duplicate member names and unpaired surrogates, and keeps its own frame stack, so nesting is a typed error
//! rather than a stack overflow. [`render_within`] is the display view, within a byte limit the caller names, and fails
//! for values JSON cannot represent.

use alloc::collections::BTreeSet;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::cell::Cell;

use num_bigint::BigInt;
use num_traits::{One, Signed, Zero, pow};

use crate::error::{CanonicalError, JsonSyntaxReason, NotJson, NumberBound, size};
use crate::metering::{Allowance, InputCharge, Stopped, Unlimited};
use crate::preview::Preview;
use crate::value::{Array, MAX_DEPTH, Map, Rational, Text, Value};

/// The largest accepted `|fraction digits - exponent|` of a JSON number, bounding the `10^scale` it materialises.
pub const DEFAULT_MAX_SCALE: u32 = crate::generated::limits::as_u32::CANONICAL_MAX_SCALE;

/// The most significant digits a JSON number's significand (integer and fraction digits, leading zeros aside) or
/// exponent may have, read or written. Decimal conversion is superlinear, so the bound is checked on the text before
/// any conversion; it equals the largest scale, so every decimal of an accepted scale has a form within it.
pub const MAX_DIGITS: usize = crate::generated::limits::as_usize::CANONICAL_MAX_DIGITS;

/// The most a text's numbers may spend on their exponents, summed: each costs its exponent's magnitude, at most
/// [`DEFAULT_MAX_SCALE`] + 1. An exponent makes a short text stand for a long value (`8e9999` is six characters and
/// 10,000 digits), so this bounds what exponents add to the work of reading a text (canonical-encoding.md section 3).
pub const MAX_JSON_EXPONENTS: u64 = crate::generated::limits::CANONICAL_MAX_JSON_EXPONENTS;

/// Parses JSON text into a canonical value with the default scale bound.
pub fn parse(text: &str) -> Result<Value, CanonicalError> {
    parse_with_max_scale(text, DEFAULT_MAX_SCALE)
}

/// Parses JSON text into a canonical value, rejecting numbers whose scale exceeds `max_scale`. The bound may be
/// lowered, never raised: the spec accepts no JSON number of a scale past [`DEFAULT_MAX_SCALE`]
/// (canonical-encoding.md section 3), so a larger `max_scale` is a `TypeMismatch`, before anything is read.
pub fn parse_with_max_scale(text: &str, max_scale: u32) -> Result<Value, CanonicalError> {
    if max_scale > DEFAULT_MAX_SCALE {
        return Err(CanonicalError::TypeMismatch {
            reason: crate::error::SchemaReason::ScaleBound {
                actual: i32::try_from(max_scale).unwrap_or(i32::MAX),
                maximum: i32::try_from(DEFAULT_MAX_SCALE).unwrap_or(i32::MAX),
            },
        });
    }
    crate::metering::unlimited(
        Parser { text, bytes: text.as_bytes(), max_scale, spent: Cell::new(0), allowance: &mut Unlimited }.run(),
    )
}

/// [`parse`], taking each number's exponent charge ([`InputCharge::Exponent`], its magnitude in the budget's units)
/// from `allowance` once the number's text has passed its checks and before it is converted: the first charge it
/// refuses stops the read there (docs/specs/jlvm.md section 7, "Inputs and results"). A number with no exponent, or
/// an exponent of 0, asks for none.
///
/// # Errors
/// The text is refused ([`Stopped::Refused`]), or a charge is ([`Stopped::Exhausted`]).
pub fn parse_metered<A: Allowance>(text: &str, allowance: &mut A) -> Result<Value, Stopped<A::Stop>> {
    Parser { text, bytes: text.as_bytes(), max_scale: DEFAULT_MAX_SCALE, spent: Cell::new(0), allowance }.run()
}

/// A text kept as generalised UTF-8 (WTF-8) while parsing: `\u` escapes may leave an unpaired surrogate, which is
/// only an error once the string (or, for a member name, its object) is complete, as in the reference parser.
type Wtf8 = Vec<u8>;

enum Frame {
    InArray(Vec<Value>),
    InObject { entries: Vec<(Wtf8, Value)>, seen: BTreeSet<Wtf8>, key: Wtf8 },
}

enum State {
    ExpectValue,
    ExpectKey,
    Deliver(Value),
}

enum Delivered {
    Next(State, usize),
    Done(Value),
}

struct Parser<'a, S> {
    text: &'a str,
    bytes: &'a [u8],
    max_scale: u32,
    /// What the numbers read so far have spent on their exponents.
    spent: Cell<u64>,
    allowance: &'a mut dyn Allowance<Stop = S>,
}

/// A number's text, checked, not yet converted: its digits, sign and scale, where it starts and ends, and its
/// exponent's magnitude in the budget's units.
struct Checked<'t> {
    int_digits: &'t str,
    frac_digits: &'t str,
    negative: bool,
    scale: i128,
    start: usize,
    end: usize,
    units: u64,
}

fn syntax(offset: usize, reason: JsonSyntaxReason) -> CanonicalError {
    CanonicalError::JsonSyntax { offset: size(offset), reason }
}

impl<'a, S> Parser<'a, S> {
    fn at(&self, i: usize) -> Option<u8> {
        self.bytes.get(i).copied()
    }

    fn skip_ws(&self, mut i: usize) -> usize {
        while matches!(self.at(i), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            i = i.saturating_add(1);
        }
        i
    }

    fn digits(&self, mut i: usize) -> usize {
        while self.at(i).is_some_and(|b| b.is_ascii_digit()) {
            i = i.saturating_add(1);
        }
        i
    }

    fn run(&mut self) -> Result<Value, Stopped<S>> {
        let mut stack: Vec<Frame> = Vec::new();
        let mut pos = 0usize;
        let mut state = State::ExpectValue;
        loop {
            (state, pos) = match state {
                State::ExpectValue => self.expect_value(&mut stack, pos)?,
                State::ExpectKey => self.expect_key(&mut stack, pos)?,
                State::Deliver(v) => match self.deliver(&mut stack, pos, v)? {
                    Delivered::Next(state, next) => (state, next),
                    Delivered::Done(v) => return Ok(v),
                },
            };
        }
    }

    fn expect_value(&mut self, stack: &mut Vec<Frame>, pos: usize) -> Result<(State, usize), Stopped<S>> {
        let p = self.skip_ws(pos);
        match self.at(p) {
            // a container opened inside MAX_DEPTH open ones is refused at its bracket, an empty one too
            // (canonical-encoding.md section 3): the first fault in reading order
            Some(b'{' | b'[') if stack.len() >= MAX_DEPTH => {
                Err(CanonicalError::DepthExceeded { limit: size(MAX_DEPTH) }.into())
            }
            Some(open @ (b'{' | b'[')) => {
                let q = self.skip_ws(p.saturating_add(1));
                let is_object = open == b'{';
                if self.at(q) == Some(if is_object { b'}' } else { b']' }) {
                    let empty = if is_object {
                        Value::Map(Map::new(Vec::new())?)
                    } else {
                        Value::Array(Array::new(Vec::new())?)
                    };
                    Ok((State::Deliver(empty), q.saturating_add(1)))
                } else if is_object {
                    stack.push(Frame::InObject { entries: Vec::new(), seen: BTreeSet::new(), key: Vec::new() });
                    Ok((State::ExpectKey, q))
                } else {
                    stack.push(Frame::InArray(Vec::new()));
                    Ok((State::ExpectValue, q))
                }
            }
            Some(c) if c == b'-' || c.is_ascii_digit() => {
                let checked = self.number(p)?;
                // the exponent's charge after the number's text checks and before it is converted (jlvm.md section 7)
                if checked.units > 0 {
                    self.allowance
                        .take(InputCharge::Exponent { magnitude: checked.units })
                        .map_err(Stopped::Exhausted)?;
                }
                let end = checked.end;
                Ok((State::Deliver(Self::converted(&checked)?), end))
            }
            Some(_) => Ok(self.scalar(p).map(|(v, next)| (State::Deliver(v), next))?),
            None => Err(syntax(p, JsonSyntaxReason::ExpectedValue).into()),
        }
    }

    fn expect_key(&self, stack: &mut [Frame], pos: usize) -> Result<(State, usize), CanonicalError> {
        let p = self.skip_ws(pos);
        if self.at(p) != Some(b'"') {
            return Err(syntax(p, JsonSyntaxReason::ExpectedMemberName));
        }
        let (name, next) = self.string(p)?;
        let Some(Frame::InObject { seen, key, .. }) = stack.last_mut() else {
            return Err(syntax(p, JsonSyntaxReason::ExpectedValue));
        };
        if seen.contains(&name) {
            return Err(CanonicalError::DuplicateKey { key: Preview::of_wtf8(&name) });
        }
        let colon = self.skip_ws(next);
        if self.at(colon) != Some(b':') {
            return Err(syntax(colon, JsonSyntaxReason::ExpectedColon));
        }
        seen.insert(name.clone());
        *key = name;
        Ok((State::ExpectValue, colon.saturating_add(1)))
    }

    /// Hands a complete value to the enclosing array or object, closing it when its bracket follows.
    fn deliver(&self, stack: &mut Vec<Frame>, pos: usize, v: Value) -> Result<Delivered, CanonicalError> {
        let p = self.skip_ws(pos);
        let after = p.saturating_add(1);
        match (stack.last_mut(), self.at(p)) {
            (None, _) if p == self.bytes.len() => Ok(Delivered::Done(v)),
            (None, _) => Err(syntax(p, JsonSyntaxReason::TrailingContent)),
            (Some(Frame::InArray(items)), Some(b',')) => {
                items.push(v);
                Ok(Delivered::Next(State::ExpectValue, after))
            }
            (Some(Frame::InArray(_)), Some(b']')) => {
                let Some(Frame::InArray(mut items)) = stack.pop() else {
                    return Err(syntax(p, JsonSyntaxReason::ExpectedCommaOrBracket));
                };
                items.push(v);
                Ok(Delivered::Next(State::Deliver(Value::Array(Array::new(items)?)), after))
            }
            (Some(Frame::InArray(_)), _) => Err(syntax(p, JsonSyntaxReason::ExpectedCommaOrBracket)),
            (Some(Frame::InObject { entries, key, .. }), Some(b',')) => {
                entries.push((core::mem::take(key), v));
                Ok(Delivered::Next(State::ExpectKey, after))
            }
            (Some(Frame::InObject { .. }), Some(b'}')) => {
                let Some(Frame::InObject { mut entries, key, .. }) = stack.pop() else {
                    return Err(syntax(p, JsonSyntaxReason::ExpectedCommaOrBrace));
                };
                entries.push((key, v));
                Ok(Delivered::Next(State::Deliver(Value::Map(object(entries)?)), after))
            }
            (Some(Frame::InObject { .. }), _) => Err(syntax(p, JsonSyntaxReason::ExpectedCommaOrBrace)),
        }
    }

    fn scalar(&self, p: usize) -> Result<(Value, usize), CanonicalError> {
        let rest = self.text.get(p..).unwrap_or("");
        match self.at(p) {
            Some(b'"') => {
                let (s, next) = self.string(p)?;
                String::from_utf8(s).map(|t| (Value::text(t), next)).map_err(|_| CanonicalError::UnpairedSurrogate)
            }
            Some(b't') if rest.starts_with("true") => Ok((Value::Bool(true), p.saturating_add(4))),
            Some(b'f') if rest.starts_with("false") => Ok((Value::Bool(false), p.saturating_add(5))),
            Some(b'n') if rest.starts_with("null") => Ok((Value::Null, p.saturating_add(4))),
            _ => Err(syntax(p, JsonSyntaxReason::ExpectedValue)),
        }
    }

    /// `-? (0 | [1-9][0-9]*) (. [0-9]+)? ([eE] [+-]? [0-9]+)?`, checked before any conversion: its digits counted, then
    /// its scale checked, then its exponent charged to the text's budget ([`MAX_JSON_EXPONENTS`]). A refusal describes
    /// the number by its length and byte offset, never its text, whose size the caller chose.
    fn number(&self, p: usize) -> Result<Checked<'a>, CanonicalError> {
        let text: &'a str = self.text;
        let negative = self.at(p) == Some(b'-');
        let int_start = if negative { p.saturating_add(1) } else { p };
        let int_end = self.digits(int_start);
        let has_frac = self.at(int_end) == Some(b'.');
        let frac_end = if has_frac { self.digits(int_end.saturating_add(1)) } else { int_end };
        let has_exp = matches!(self.at(frac_end), Some(b'e' | b'E'));
        let exp_sign = self.at(frac_end.saturating_add(1));
        let exp_start = if has_exp && matches!(exp_sign, Some(b'+' | b'-')) {
            frac_end.saturating_add(2)
        } else {
            frac_end.saturating_add(1)
        };
        let end = if has_exp { self.digits(exp_start) } else { frac_end };
        let slice = |a: usize, b: usize| text.get(a..b).unwrap_or("");
        let invalid = |bound| CanonicalError::InvalidNumber {
            length: Some(size(end.saturating_sub(p))),
            offset: Some(size(p)),
            bound,
        };
        let bounded = |bound| invalid(Some(bound));
        let int_digits = slice(int_start, int_end);
        let frac_digits = if has_frac { slice(int_end.saturating_add(1), frac_end) } else { "" };
        let exp_digits = if has_exp { slice(exp_start, end) } else { "0" };
        let malformed = int_digits.is_empty()
            || (int_digits.len() > 1 && int_digits.starts_with('0'))
            || (has_frac && frac_digits.is_empty())
            || (has_exp && exp_digits.is_empty());
        if malformed {
            return Err(invalid(None));
        }
        // the integer digits have no leading zeros but a lone 0, after which the fraction's leading zeros are not counted
        let significand = if int_digits == "0" {
            frac_digits.trim_start_matches('0').len()
        } else {
            int_digits.len().saturating_add(frac_digits.len())
        };
        let exponent_digits = exp_digits.trim_start_matches('0').len();
        if let Some(digits) = [significand, exponent_digits].into_iter().find(|d| *d > MAX_DIGITS) {
            return Err(bounded(NumberBound::Digits { digits: size(digits), limit: size(MAX_DIGITS) }));
        }
        // saturating: any exponent past i128 is far outside every accepted scale
        let magnitude = exp_digits
            .bytes()
            .fold(0i128, |acc, d| acc.saturating_mul(10).saturating_add(i128::from(d.wrapping_sub(b'0'))));
        let exponent = if has_exp && exp_sign == Some(b'-') { magnitude.saturating_neg() } else { magnitude };
        let scale = i128::try_from(frac_digits.len()).unwrap_or(i128::MAX).saturating_sub(exponent);
        let max = i128::from(self.max_scale);
        if scale.saturating_abs() > max {
            return Err(bounded(NumberBound::Scale {
                scale: i32::try_from(scale).unwrap_or(if scale < 0 { i32::MIN } else { i32::MAX }),
                limit: u64::from(self.max_scale),
            }));
        }
        // its exponent's magnitude, at most one past the largest scale: what it may add to the value's digits
        let cost = u64::try_from(magnitude.min(i128::from(DEFAULT_MAX_SCALE).saturating_add(1))).unwrap_or(u64::MAX);
        let total = self.spent.get().saturating_add(cost);
        if total > MAX_JSON_EXPONENTS {
            return Err(bounded(NumberBound::Exponents { exponents: total, limit: MAX_JSON_EXPONENTS }));
        }
        self.spent.set(total);
        Ok(Checked { int_digits, frac_digits, negative, scale, start: p, end, units: cost })
    }

    /// A checked number, converted exactly.
    fn converted(n: &Checked<'_>) -> Result<Value, CanonicalError> {
        let invalid = || CanonicalError::InvalidNumber {
            length: Some(size(n.end.saturating_sub(n.start))),
            offset: Some(size(n.start)),
            bound: None,
        };
        let mut all_digits = String::with_capacity(n.int_digits.len().saturating_add(n.frac_digits.len()));
        all_digits.push_str(n.int_digits);
        all_digits.push_str(n.frac_digits);
        let unscaled = BigInt::parse_bytes(all_digits.as_bytes(), 10).ok_or_else(invalid)?;
        let unscaled = if n.negative { -unscaled } else { unscaled };
        let magnitude = usize::try_from(n.scale.unsigned_abs()).map_err(|_| invalid())?;
        // a decimal's denominator is 10^scale: reduced by its primes 2 and 5 alone, never by a general gcd
        if n.scale >= 0 {
            Ok(Value::decimal(&unscaled, magnitude)?)
        } else {
            // a positive exponent can take an integer past MAX_INTEGER_BITS (9e9999): refused, as every producer does
            Ok(Value::integer(unscaled * pow(BigInt::from(10u8), magnitude))?)
        }
    }

    /// A JSON string from its opening quote, as WTF-8, and the offset after the closing quote.
    fn string(&self, open: usize) -> Result<(Wtf8, usize), CanonicalError> {
        let mut out = Wtf8Builder::default();
        let mut i = open.saturating_add(1);
        loop {
            let Some(b) = self.at(i) else {
                return Err(syntax(i, JsonSyntaxReason::UnterminatedString));
            };
            match b {
                b'"' => return Ok((out.finish(), i.saturating_add(1))),
                0x00..=0x1f => return Err(syntax(i, JsonSyntaxReason::ControlCharacter)),
                b'\\' => {
                    let simple = match self.at(i.saturating_add(1)) {
                        Some(b'"') => Some(b'"'),
                        Some(b'\\') => Some(b'\\'),
                        Some(b'/') => Some(b'/'),
                        Some(b'b') => Some(0x08),
                        Some(b'f') => Some(0x0c),
                        Some(b'n') => Some(b'\n'),
                        Some(b'r') => Some(b'\r'),
                        Some(b't') => Some(b'\t'),
                        Some(b'u') => None,
                        _ => return Err(syntax(i, JsonSyntaxReason::InvalidEscape)),
                    };
                    if let Some(c) = simple {
                        out.byte(c);
                        i = i.saturating_add(2);
                    } else {
                        let hex = self
                            .bytes
                            .get(i.saturating_add(2)..i.saturating_add(6))
                            .ok_or_else(|| syntax(i, JsonSyntaxReason::InvalidEscape))?;
                        let unit = hex
                            .iter()
                            .try_fold(0u16, |acc, &h| hex_digit(h).map(|d| acc.wrapping_shl(4) | u16::from(d)));
                        out.unit(unit.ok_or_else(|| syntax(i, JsonSyntaxReason::InvalidEscape))?);
                        i = i.saturating_add(6);
                    }
                }
                _ => {
                    out.byte(b);
                    i = i.saturating_add(1);
                }
            }
        }
    }
}

fn hex_digit(h: u8) -> Option<u8> {
    char::from(h).to_digit(16).and_then(|d| u8::try_from(d).ok())
}

/// Builds WTF-8: a high surrogate escape followed directly by a low one is a pair; any other surrogate stays unpaired.
#[derive(Default)]
struct Wtf8Builder {
    out: Vec<u8>,
    high: Option<u16>,
}

impl Wtf8Builder {
    fn flush(&mut self) {
        if let Some(h) = self.high.take() {
            self.lone(h);
        }
    }

    /// The 3-byte generalised UTF-8 form of a surrogate code unit.
    fn lone(&mut self, s: u16) {
        let [hi, lo] = s.to_be_bytes();
        self.out.extend_from_slice(&[0xe0 | (hi >> 4), 0x80 | ((hi & 0x0f) << 2) | (lo >> 6), 0x80 | (lo & 0x3f)]);
    }

    fn byte(&mut self, b: u8) {
        self.flush();
        self.out.push(b);
    }

    fn unit(&mut self, u: u16) {
        let is_high = (0xd800..=0xdbff).contains(&u);
        let is_low = (0xdc00..=0xdfff).contains(&u);
        match self.high.take() {
            Some(h) if is_low => {
                // the 20-bit payload is added to 0x10000, not ORed: payloads from U+20000 up have bit 16 set
                let code = ((u32::from(h & 0x3ff) << 10) | u32::from(u & 0x3ff)).wrapping_add(0x1_0000);
                self.char(code);
                return;
            }
            Some(h) => self.lone(h),
            None => {}
        }
        if is_high {
            self.high = Some(u);
        } else if is_low {
            self.lone(u);
        } else {
            self.char(u32::from(u));
        }
    }

    fn char(&mut self, code: u32) {
        let c = char::from_u32(code).unwrap_or(char::REPLACEMENT_CHARACTER);
        let mut buf = [0u8; 4];
        self.out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
    }

    fn finish(mut self) -> Wtf8 {
        self.flush();
        self.out
    }
}

/// An object's members as a map, checked in member order as the reference implementation does: an unpaired
/// surrogate in a name, then the depth limit.
fn object(entries: Vec<(Wtf8, Value)>) -> Result<Map, CanonicalError> {
    let named = entries
        .into_iter()
        .map(|(k, v)| String::from_utf8(k).map(|k| (k, v)).map_err(|_| CanonicalError::UnpairedSurrogate))
        .collect::<Result<Vec<_>, _>>()?;
    Map::new(named)
}

// ------------------------------------------------------------------------------------------------ render

/// Why a value was not rendered (`render-error` of `shared/schemas/codec-errors.cddl`): JSON cannot represent it
/// (`Canonical`: bytes, a rational with no terminating decimal, or a number past the bounds [`parse`] accepts), or its
/// JSON is longer than the limit (`TooLarge`: the limit alone, nothing measured).
pub use crate::error::RenderError;

/// The longest JSON rendering, 2^29 - 24 UTF-8 bytes (`canonical-max-render-bytes`, conformance.md section 4), in every
/// SDK: a caller's larger limit is applied as it.
pub const MAX_RENDER_BYTES: usize = crate::generated::limits::as_usize::CANONICAL_MAX_RENDER_BYTES;

/// Compact JSON with object members in code-point order of their names, if it is at most `max_bytes` long in UTF-8 (a
/// limit past [`MAX_RENDER_BYTES`] is the ceiling).
/// Fails for bytes, non-terminating rationals and over-long numbers, and with `TooLarge` at the first part found past
/// the limit, whichever comes first. Never recursive: its explicit stack holds at most [`MAX_DEPTH`] open containers.
///
/// O(min(weight, `max_bytes`)): a value's JSON is at least as long in UTF-8 as its weight (each node writes at least a
/// byte, a text or key its UTF-8 and quotes, a number of `l` whole limbs more than `l` digits), so each part is refused
/// in O(1) when its weight is over what is left, and every part written fits; escaped text is counted before it is
/// written. An object's members are put in code-point order when it is opened, in time linear in its weight
/// ([`Map::code_point_entries`](crate::Map::code_point_entries)), and only an object that fits is opened. There is no
/// render without a limit.
pub fn render_within(value: &Value, max_bytes: usize) -> Result<String, RenderError> {
    let mut out = Budget { out: String::new(), used: 0, max: max_bytes.min(MAX_RENDER_BYTES) };
    write_json(&mut out, value)?;
    Ok(out.out)
}

/// Where rendered text goes. The renderer gives it each byte of the rendering once, in order, and nothing else.
trait TextOut {
    fn put(&mut self, piece: &str);
}

impl TextOut for String {
    fn put(&mut self, piece: &str) {
        self.push_str(piece);
    }
}

/// The output so far, the UTF-8 bytes written to it, and its limit.
struct Budget<O> {
    out: O,
    used: usize,
    max: usize,
}

impl<O: TextOut> Budget<O> {
    fn refused(&self) -> RenderError {
        RenderError::TooLarge { limit: crate::error::ceilinged(self.max) }
    }

    fn left(&self) -> usize {
        self.max.saturating_sub(self.used)
    }

    /// Whether a part of at least `weight` bytes can still fit.
    fn admits(&self, weight: u64) -> Result<(), RenderError> {
        if usize::try_from(weight).is_ok_and(|w| w <= self.left()) { Ok(()) } else { Err(self.refused()) }
    }

    /// Writes `piece` if it fits.
    fn push(&mut self, piece: &str) -> Result<(), RenderError> {
        if piece.len() > self.left() {
            return Err(self.refused());
        }
        self.out.put(piece);
        self.used = self.used.saturating_add(piece.len());
        Ok(())
    }

    /// Writes `s` quoted and escaped, counted before it is written: runs that need no escape go straight from `s`.
    fn quote(&mut self, s: &str) -> Result<(), RenderError> {
        let length = quoted_len(s);
        if length > self.left() {
            return Err(self.refused());
        }
        let unescaped = |out: &mut O, run: Option<&str>| {
            if let Some(r) = run.filter(|r| !r.is_empty()) {
                out.put(r);
            }
        };
        self.out.put("\"");
        let mut run = 0;
        for (i, c) in s.char_indices() {
            if let Some(e) = escape(c) {
                unescaped(&mut self.out, s.get(run..i));
                e.write(&mut self.out);
                run = i.saturating_add(c.len_utf8());
            }
        }
        unescaped(&mut self.out, s.get(run..));
        self.out.put("\"");
        self.used = self.used.saturating_add(length);
        Ok(())
    }
}

/// An array or object being rendered: the elements still to come, and whether one has been written.
enum Open<'a> {
    Items { items: core::slice::Iter<'a, Value>, started: bool },
    Members { members: alloc::vec::IntoIter<(&'a Text, &'a Value)>, started: bool },
}

/// Never recursive: an explicit stack holds one open container per level of nesting (at most [`MAX_DEPTH`]).
fn write_json<O: TextOut>(out: &mut Budget<O>, value: &Value) -> Result<(), RenderError> {
    let mut stack: Vec<Open<'_>> = Vec::new();
    let mut next = Some(value);
    loop {
        if let Some(v) = next {
            out.admits(v.weight())?;
        }
        match next.take() {
            Some(Value::Null) => out.push("null")?,
            Some(Value::Bool(b)) => out.push(if *b { "true" } else { "false" })?,
            Some(Value::Int(n)) => out.push(&integer_text(n))?,
            Some(Value::Rational(r)) => {
                out.push(&decimal(r).map_err(|what| CanonicalError::NotJsonRepresentable { what })?)?;
            }
            Some(Value::Text(s)) => out.quote(s)?,
            Some(Value::Bytes(_)) => return Err(CanonicalError::NotJsonRepresentable { what: NotJson::Bytes }.into()),
            Some(Value::Array(a)) => {
                out.push("[")?;
                stack.push(Open::Items { items: a.items().iter(), started: false });
            }
            Some(Value::Map(m)) => {
                out.push("{")?;
                stack.push(Open::Members { members: m.code_point_entries().into_iter(), started: false });
            }
            None => {}
        }
        let Some(open) = stack.last_mut() else {
            return Ok(());
        };
        let closed = match open {
            Open::Items { items, started } => match items.next() {
                None => Some("]"),
                Some(v) => {
                    if *started {
                        out.push(",")?;
                    }
                    *started = true;
                    next = Some(v);
                    None
                }
            },
            Open::Members { members, started } => match members.next() {
                None => Some("}"),
                Some((k, v)) => {
                    if *started {
                        out.push(",")?;
                    }
                    *started = true;
                    out.quote(k)?;
                    out.push(":")?;
                    next = Some(v);
                    None
                }
            },
        };
        if let Some(close) = closed {
            out.push(close)?;
            stack.pop();
        }
    }
}

/// An integer's decimal, which [`parse`] reads back: total, since every integer is within
/// [`crate::value::MAX_INTEGER_BITS`], so it has at most [`MAX_DIGITS`] digits and converting it is bounded work.
fn integer_text(n: &crate::value::Int) -> String {
    n.to_string()
}

/// `text`, a plain decimal, when its significant digits and scale are within the bounds [`parse`] accepts.
fn within(text: String) -> Option<String> {
    let unsigned = text.strip_prefix('-').unwrap_or(&text);
    let (int_part, frac_part) = unsigned.split_once('.').unwrap_or((unsigned, ""));
    let significand = if int_part == "0" {
        frac_part.trim_start_matches('0').len()
    } else {
        int_part.trim_start_matches('0').len().saturating_add(frac_part.len())
    };
    let scale_ok = u32::try_from(frac_part.len()).is_ok_and(|s| s <= DEFAULT_MAX_SCALE);
    (significand <= MAX_DIGITS && scale_ok).then_some(text)
}

/// How JSON writes a character it escapes: a short escape, or `\u00` and two hex digits for the other controls.
enum Escape {
    Short(&'static str),
    Control([u8; 2]),
}

impl Escape {
    fn write<O: TextOut>(&self, out: &mut O) {
        match self {
            Self::Short(e) => out.put(e),
            Self::Control(hex) => {
                out.put("\\u00");
                out.put(core::str::from_utf8(hex).unwrap_or_default());
            }
        }
    }

    const fn len(&self) -> usize {
        match self {
            Self::Short(e) => e.len(),
            Self::Control(_) => 6,
        }
    }
}

fn escape(c: char) -> Option<Escape> {
    match c {
        '"' => Some(Escape::Short("\\\"")),
        '\\' => Some(Escape::Short("\\\\")),
        '\n' => Some(Escape::Short("\\n")),
        '\r' => Some(Escape::Short("\\r")),
        '\t' => Some(Escape::Short("\\t")),
        '\u{8}' => Some(Escape::Short("\\b")),
        '\u{c}' => Some(Escape::Short("\\f")),
        c if c < ' ' => {
            const HEX: &[u8; 16] = b"0123456789abcdef";
            let digit = |d: u32| usize::try_from(d).ok().and_then(|d| HEX.get(d)).copied().unwrap_or(b'0');
            let code = u32::from(c);
            Some(Escape::Control([digit(code >> 4), digit(code & 0xf)]))
        }
        _ => None,
    }
}

/// The length of `s` quoted and escaped as [`Budget::quote`] writes it, in UTF-8 bytes.
fn quoted_len(s: &str) -> usize {
    s.chars().fold(2usize, |n, c| n.saturating_add(escape(c).map_or(c.len_utf8(), |e| e.len())))
}

/// `log2(5)` in millionths, rounded down: the bits per factor of five.
const MICRO_BITS_PER_FIVE: u64 = 2_321_928;

/// `Some((a, b))` when `d = 2^a 5^b`, so that `1/d` terminates, and the big-number divisions and exponentiations it
/// took: at most four, whatever `d`. The twos are the low zero bits; the power of five is estimated from the bit length
/// (`5^b` has `floor(b log2 5) + 1` bits, and the neighbours absorb any rounding) and checked by exponentiation, never
/// found one division per factor (14,306 of them for `5^14306`, the widest a rational's denominator is).
pub(crate) fn twos_and_fives(d: &BigInt) -> (Option<(u64, u64)>, u32) {
    let twos = d.trailing_zeros().unwrap_or(0);
    let rest: BigInt = d >> twos;
    if rest.is_one() {
        return (Some((twos, 0)), 0);
    }
    if !(&rest % 5u8).is_zero() {
        return (None, 1);
    }
    let estimate =
        rest.bits().saturating_sub(1).saturating_mul(1_000_000).checked_div(MICRO_BITS_PER_FIVE).unwrap_or(0);
    // b log2 5 lies in [bits - 1, bits), under half a factor wide, so b is the estimate's ceiling but for rounding
    let candidates = [estimate.saturating_add(1), estimate, estimate.saturating_sub(1)];
    let five = BigInt::from(5u8);
    let (found, steps) = candidates.iter().fold((None, 1u32), |(found, steps), &b| match (found, usize::try_from(b)) {
        (Some(f), _) => (Some(f), steps),
        (None, Ok(e)) if b > 0 => ((pow(five.clone(), e) == rest).then_some(b), steps.saturating_add(1)),
        (None, _) => (None, steps),
    });
    (found.map(|b| (twos, b)), steps)
}

/// The exact decimal of `r`, within the bounds [`parse`] accepts: [`NotJson::NonTerminatingRational`] when its
/// denominator has prime factors other than 2 and 5, [`NotJson::OverLongNumber`] past the bounds, both found from the
/// denominator's factors ([`twos_and_fives`]) before any digit is produced.
pub fn decimal(r: &Rational) -> Result<String, NotJson> {
    let d = r.denominator();
    let (twos, fives) = twos_and_fives(d).0.ok_or(NotJson::NonTerminatingRational)?;
    let scale = usize::try_from(twos.max(fives))
        .ok()
        .filter(|s| u32::try_from(*s).is_ok_and(|s| s <= DEFAULT_MAX_SCALE))
        .ok_or(NotJson::OverLongNumber)?;
    // 10^scale is a multiple of d, so the division is exact
    let scaled = r.numerator() * (pow(BigInt::from(10u8), scale) / d);
    let digits = scaled.abs().to_string();
    let mut padded = "0".repeat(scale.saturating_add(1).saturating_sub(digits.len()));
    padded.push_str(&digits);
    let (int_part, frac_part) = padded.split_at(padded.len().saturating_sub(scale));
    let sign = if scaled.is_negative() { "-" } else { "" };
    within(alloc::format!("{sign}{int_part}.{frac_part}")).ok_or(NotJson::OverLongNumber)
}

/// `log2(10)` in millionths, rounded down and up: the bits per decimal digit, bracketed.
const MICRO_BITS_PER_DIGIT: (u64, u64) = (3_321_928, 3_321_929);

/// Whether [`decimal`] writes `r`, decided without writing a digit: the refusal it gives, or none. The scale comes from
/// the denominator's factors ([`twos_and_fives`]), as in [`decimal`]; the digits of the decimal of `n/d` at scale `s`
/// are those of `|n| 10^s / d`, at most [`MAX_DIGITS`] exactly when `|n| 10^s < d 10^MAX_DIGITS`, which bit lengths
/// decide unless the two sides are within about two bits of each other, and one product of powers of ten decides
/// otherwise. So a value's numbers can be checked for a JSON form in time that never grows with the digits they would
/// write.
pub fn has_decimal(r: &Rational) -> Result<(), NotJson> {
    let (twos, fives) = twos_and_fives(r.denominator()).0.ok_or(NotJson::NonTerminatingRational)?;
    let scale = twos.max(fives);
    if scale > u64::from(DEFAULT_MAX_SCALE) {
        return Err(NotJson::OverLongNumber);
    }
    let digits = u64::try_from(MAX_DIGITS).unwrap_or(u64::MAX);
    let common = scale.min(digits);
    let (n, d) = (r.numerator().magnitude(), r.denominator().magnitude());
    if below_scaled(n, scale.saturating_sub(common), d, digits.saturating_sub(common)) {
        Ok(())
    } else {
        Err(NotJson::OverLongNumber)
    }
}

/// Whether `a 10^i < b 10^j`, for positive `a` and `b`. `log2(x 10^k)` lies in `[bits(x) - 1 + k log2 10, bits(x) + k
/// log2 10)`, so the bit lengths decide it unless those ranges overlap; then the products are compared.
fn below_scaled(a: &num_bigint::BigUint, i: u64, b: &num_bigint::BigUint, j: u64) -> bool {
    let (per_digit_low, per_digit_high) = MICRO_BITS_PER_DIGIT;
    let low = |x: &num_bigint::BigUint, k: u64| {
        x.bits().saturating_sub(1).saturating_mul(1_000_000).saturating_add(k.saturating_mul(per_digit_low))
    };
    let high = |x: &num_bigint::BigUint, k: u64| {
        x.bits().saturating_mul(1_000_000).saturating_add(k.saturating_mul(per_digit_high))
    };
    if high(a, i) <= low(b, j) {
        return true;
    }
    if low(a, i) >= high(b, j) {
        return false;
    }
    let scaled = |x: &num_bigint::BigUint, k: u64| {
        x * pow(num_bigint::BigUint::from(10u8), usize::try_from(k).unwrap_or(usize::MAX))
    };
    scaled(a, i) < scaled(b, j)
}

#[cfg(test)]
mod tests {
    use num_bigint::BigInt;
    use num_traits::{One, pow};

    use alloc::format;
    use alloc::string::String;
    use alloc::vec;

    use super::{Budget, TextOut, render_within, twos_and_fives, write_json};
    use crate::Value;
    use crate::value::MAX_DEPTH;

    /// What reached the output, as counts alone: bytes, pieces, and the longest piece.
    #[derive(Default)]
    struct Count {
        bytes: usize,
        pieces: usize,
        longest: usize,
    }

    impl TextOut for Count {
        fn put(&mut self, piece: &str) {
            self.bytes = self.bytes.saturating_add(piece.len());
            self.pieces = self.pieces.saturating_add(1);
            self.longest = self.longest.max(piece.len());
        }
    }

    fn counted(v: &Value) -> Count {
        let mut out = Budget { out: Count::default(), used: 0, max: usize::MAX };
        write_json(&mut out, v).unwrap();
        out.out
    }

    /// Each byte of a rendering is written once, whatever the value's depth or width: counted, not timed, for a
    /// depth-256 chain of arrays, a depth-256 chain of maps with escaped text at the bottom, and a 20,000-entry map.
    #[test]
    fn every_byte_of_a_rendering_is_written_once() {
        let chain = (0..MAX_DEPTH).fold(Value::int(7u8), |v, _| Value::array(vec![v]).unwrap());
        let map_chain = (0..MAX_DEPTH).fold(Value::text("a\"b\n\u{1}é😀"), |v, i| {
            Value::map([(format!("k{i}"), v), (String::from("z"), Value::int(i))]).unwrap()
        });
        let wide =
            Value::map((0..20_000u32).map(|i| {
                (format!("key{i:05}"), if i % 2 == 0 { Value::int(i) } else { Value::text(format!("v\t{i}")) })
            }))
            .unwrap();
        // the longest piece is a scalar, a run of a text or key, or an escape: never a container's text
        let cases =
            [("array chain", &chain, 1), ("map chain", &map_chain, "é😀".len()), ("wide map", &wide, "key00000".len())];
        for (name, v, longest) in cases {
            let text = render_within(v, usize::MAX).unwrap();
            let count = counted(v);
            assert_eq!(count.bytes, text.len(), "{name}: bytes written for a rendering of {}", text.len());
            assert!(
                u64::try_from(count.pieces).unwrap() <= 4 * v.weight(),
                "{name}: {} pieces for weight {}",
                count.pieces,
                v.weight()
            );
            assert_eq!(count.longest, longest, "{name}: the longest piece");
        }
        let Count { bytes, pieces, longest } = counted(&chain);
        assert_eq!((bytes, pieces, longest), (513, 513, 1));
        assert_eq!(render_within(&chain, usize::MAX).unwrap(), format!("{}7{}", "[".repeat(256), "]".repeat(256)));
    }

    /// Factoring a denominator takes at most four big-number divisions and exponentiations, whatever its width:
    /// 2^33219, 5^14306 or 3 5^14000 is factored (or found not to terminate) at once, never one division per factor,
    /// and the scale bound then refuses 1/2^33218 and 1/5^14306, the widest of each, before any digit is produced.
    #[test]
    fn factoring_a_denominator_is_bounded_whatever_its_factors() {
        let (two, five) = (BigInt::from(2u8), BigInt::from(5u8));
        let cases = [
            (pow(two.clone(), 33_219), Some((33_219, 0))),
            (pow(five.clone(), 14_306), Some((0, 14_306))),
            (pow(two.clone(), 3) * pow(five.clone(), 9_000), Some((3, 9_000))),
            (pow(five.clone(), 14_000) * 3u8, None),
            (pow(two, 100) * 3u8, None),
            (five.clone(), Some((0, 1))),
            (BigInt::one(), Some((0, 0))),
        ];
        for (d, expected) in cases {
            let (factors, steps) = twos_and_fives(&d);
            assert_eq!(factors, expected, "{} bits", d.bits());
            assert!(steps <= 4, "{steps} divisions and exponentiations for {} bits", d.bits());
        }
        // every power of five up to the widest denominator is found from its estimate
        for b in (1..=300).chain([1_000, 4_096, 9_999, 10_000, 10_001, 14_306]) {
            let (factors, steps) = twos_and_fives(&pow(five.clone(), b));
            assert_eq!(factors, Some((0, u64::try_from(b).unwrap())), "5^{b}");
            assert!(steps <= 4, "{steps} steps for 5^{b}");
        }
        // one division and one exponentiation when the estimate is right
        assert_eq!(twos_and_fives(&pow(five.clone(), 14_306)).1, 2);
        // past the scale bound, refused from the factors, before any digit is produced
        for d in [pow(BigInt::from(2u8), 33_218), pow(five, 14_306)] {
            let Ok(crate::Value::Rational(r)) = crate::Value::number(&BigInt::one(), &d) else { panic!("a rational") };
            assert_eq!(super::decimal(&r), Err(crate::error::NotJson::OverLongNumber), "{} bits", d.bits());
        }
    }

    /// [`super::has_decimal`] refuses what [`super::decimal`] refuses, for the same reason, and nothing else: at the
    /// digit bound (every numerator within two of `d 10^(10000 - s)` and of the powers of two either side of it, of
    /// either sign), at the scale bound, and for denominators of every kind.
    #[test]
    fn a_decimal_is_found_without_writing_it_as_writing_it_finds() {
        use crate::error::NotJson;
        let (two, five, ten) = (BigInt::from(2u8), BigInt::from(5u8), BigInt::from(10u8));
        let denominators = [
            two.clone(),
            five.clone(),
            ten.clone(),
            BigInt::from(3u8),
            BigInt::from(7u8) * pow(two.clone(), 10),
            pow(two.clone(), 4_000),
            pow(five.clone(), 4_000),
            pow(two.clone(), 3) * pow(five.clone(), 9_997),
            pow(two.clone(), 9_999) * 5u8,
            pow(two.clone(), 10_000),
            pow(five.clone(), 10_000),
            pow(two.clone(), 10_001),
        ];
        let (mut written, mut over_long, mut non_terminating) = (0u32, 0u32, 0u32);
        for d in &denominators {
            let scale = twos_and_fives(d).0.map_or(0, |(a, b)| a.max(b));
            let at_bound = d * pow(ten.clone(), usize::try_from(10_000u64.saturating_sub(scale)).unwrap());
            let centres = [at_bound.clone(), BigInt::one() << at_bound.bits(), BigInt::one() << (at_bound.bits() - 1)];
            let near = centres.iter().flat_map(|c| (-2i8..=2).map(move |delta| c + delta));
            for n in near.chain([BigInt::one(), BigInt::from(3u8)]).flat_map(|n| [-n.clone(), n]) {
                let Ok(Value::Rational(r)) = Value::number(&n, d) else { continue };
                let expected = super::decimal(&r).map(|_| ());
                assert_eq!(super::has_decimal(&r), expected, "{} bits over {} bits", n.bits(), d.bits());
                match expected {
                    Ok(()) => written += 1,
                    Err(NotJson::OverLongNumber) => over_long += 1,
                    Err(NotJson::NonTerminatingRational) => non_terminating += 1,
                    Err(other) => panic!("{other:?}"),
                }
            }
        }
        assert_eq!((written, over_long, non_terminating), (170, 102, 6));
    }

    /// The seeded cases the Scala, Rust and TypeScript cores draw alike (splitmix64 from `0x6a6c766d`), so that each
    /// one's check is held to its own renderer on the same rationals, and the outcomes pinned below are the same three
    /// times over. A case is a denominator `2^twos 5^fives`, one time in twenty times 3, 7, 9, 11, 13 or `2^61 - 1`, over
    /// a numerator near the digit bound for it (`d 10^(10000 - max(twos, fives))`), near a power of two there, or of any
    /// width.
    struct DecimalCases(u64);

    /// A numerator over `2^twos 5^fives extra`.
    struct DecimalCase {
        numerator: BigInt,
        twos: u64,
        fives: u64,
        extra: u64,
    }

    fn size(n: u64) -> usize {
        usize::try_from(n).unwrap()
    }

    fn denominator(twos: u64, fives: u64, extra: u64) -> BigInt {
        (BigInt::one() << twos) * pow(BigInt::from(5u8), size(fives)) * BigInt::from(extra)
    }

    impl DecimalCases {
        fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mixed = (self.0 ^ (self.0 >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            let mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            mixed ^ (mixed >> 31)
        }

        fn below(&mut self, bound: u64) -> u64 {
            self.next().checked_rem(bound).unwrap()
        }

        /// A number exactly `width` bits wide: `ceil(width / 64)` draws, most significant first, cut to `width` bits,
        /// its top bit set.
        fn bits(&mut self, width: u64) -> BigInt {
            let drawn = (0..width.div_ceil(64)).fold(BigInt::ZERO, |acc, _| (acc << 64u32) | BigInt::from(self.next()));
            let top = width.checked_sub(1).unwrap();
            (drawn & ((BigInt::one() << width) - BigInt::one())) | (BigInt::one() << top)
        }

        fn pick(&mut self, small: u64, near: u64, wide: u64) -> u64 {
            match self.below(3) {
                0 => self.below(small),
                1 => near.checked_add(self.below(21)).unwrap(),
                _ => self.below(wide),
            }
        }

        fn case(&mut self) -> DecimalCase {
            let (twos, fives, extra, over) = loop {
                let kind = self.below(10);
                let (twos, fives) = if kind < 4 {
                    let twos = self.pick(41, 9990, 14_001);
                    (twos, self.pick(41, 9990, 14_307))
                } else if kind < 7 {
                    let scale = match self.below(3) {
                        0 => self.below(10_000).checked_add(1).unwrap(),
                        1 => self.below(6).checked_add(9995).unwrap(),
                        _ => self.below(30).checked_add(1).unwrap(),
                    };
                    let other = |cases: &mut Self| cases.below(scale.checked_add(1).unwrap());
                    if self.below(2) == 0 { (scale, other(self)) } else { (other(self), scale) }
                } else {
                    let twos = self.below(3001);
                    (twos, self.below(3001))
                };
                let extra =
                    if self.below(20) == 0 { [3, 7, 9, 11, 13, 0x1FFF_FFFF_FFFF_FFFF][size(self.below(6))] } else { 1 };
                let over = denominator(twos, fives, extra);
                if over > BigInt::one() && over.bits() <= crate::MAX_RATIONAL_BITS {
                    break (twos, fives, extra, over);
                }
            };
            let bound = over * pow(BigInt::from(10u8), 10_000usize.saturating_sub(size(twos.max(fives))));
            let numerator = match self.below(20) {
                0..8 => bound + BigInt::from(self.below(101)) - BigInt::from(50u8),
                8..14 => {
                    let width = bound.bits().saturating_add(self.below(9)).saturating_sub(4).max(1);
                    self.bits(width)
                }
                14..17 => {
                    let exponent = bound.bits().saturating_add(self.below(7)).saturating_sub(3);
                    (BigInt::one() << exponent) + BigInt::from(self.below(7)) - BigInt::from(3u8)
                }
                _ => {
                    let width = self.below(crate::MAX_RATIONAL_BITS).checked_add(1).unwrap();
                    self.bits(width)
                }
            };
            let numerator = if self.below(2) == 0 { -numerator } else { numerator };
            DecimalCase { numerator, twos, fives, extra }
        }
    }

    /// What became of a seeded case: written, refused as over-long or as non-terminating, or skipped.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum DecimalOutcome {
        Written,
        OverLong,
        NonTerminating,
        Skipped,
    }

    impl DecimalOutcome {
        /// The tag the digest folds in, the same in every core.
        fn tag(self) -> u64 {
            match self {
                Self::Written => 0,
                Self::OverLong => 1,
                Self::NonTerminating => 2,
                Self::Skipped => 3,
            }
        }
    }

    /// The case's rational, or `None` when its numerator is 0 or too wide, or it reduces to an integer. Over `2^twos
    /// 5^fives` it is reduced as a decimal (twos and fives only), so no general gcd of the wide parts runs.
    fn decimal_case(c: &DecimalCase) -> Option<crate::value::Rational> {
        use crate::value::{Rational, Reduced};
        if c.numerator == BigInt::ZERO || c.numerator.bits() > crate::MAX_RATIONAL_BITS {
            return None;
        }
        if c.extra == 1 {
            let scale = c.twos.max(c.fives);
            let unscaled = (c.numerator.clone() << scale.checked_sub(c.twos).unwrap())
                * pow(BigInt::from(5u8), size(scale.checked_sub(c.fives).unwrap()));
            match Rational::reduce_decimal(&unscaled, size(scale)) {
                Some(Reduced::Fraction(r)) => Some(r),
                Some(Reduced::Integer(_)) => None,
                None => panic!("{} bits over 2^{} 5^{} reduce within the bounds", c.numerator.bits(), c.twos, c.fives),
            }
        } else {
            match Value::number(&c.numerator, &denominator(c.twos, c.fives, c.extra)) {
                Ok(Value::Rational(r)) => Some(r),
                Ok(_) => None,
                Err(e) => panic!("{} bits over 2^{} 5^{} {}: {e:?}", c.numerator.bits(), c.twos, c.fives, c.extra),
            }
        }
    }

    /// [`super::has_decimal`] refuses what [`super::decimal`] refuses, for the same reason, and nothing else, on 320
    /// seeded cases at the digit and scale bounds. Each case, in order, folds into an FNV-1a digest: its sign, the low 64
    /// bits of its numerator's magnitude and of its denominator, and its outcome's tag. The Scala and TypeScript cores pin
    /// the same counts, digest and final generator state, so the three draw the same cases and reach the same outcomes.
    /// The pins were computed independently from `canonical-encoding.md`'s rule: the reduced `n/d` is written when its
    /// scale `s` is at most 10000 and `|n| 10^s < d 10^10000`.
    #[test]
    fn a_decimal_is_found_without_writing_it_on_the_shared_seeded_cases() {
        use crate::error::NotJson;
        let mut cases = DecimalCases(0x6A6C_766D);
        let outcomes: alloc::vec::Vec<(DecimalCase, DecimalOutcome)> = (0..320)
            .map(|_| {
                let c = cases.case();
                let outcome = decimal_case(&c).map_or(DecimalOutcome::Skipped, |r| {
                    let expected = super::decimal(&r).map(|_| ());
                    assert_eq!(
                        super::has_decimal(&r),
                        expected,
                        "{} bits over 2^{} 5^{} {}",
                        c.numerator.bits(),
                        c.twos,
                        c.fives,
                        c.extra
                    );
                    match expected {
                        Ok(()) => DecimalOutcome::Written,
                        Err(NotJson::OverLongNumber) => DecimalOutcome::OverLong,
                        Err(NotJson::NonTerminatingRational) => DecimalOutcome::NonTerminating,
                        Err(other) => panic!("{other:?}"),
                    }
                });
                (c, outcome)
            })
            .collect();
        let count = |o: DecimalOutcome| outcomes.iter().filter(|(_, x)| *x == o).count();
        let counts = [
            DecimalOutcome::Written,
            DecimalOutcome::OverLong,
            DecimalOutcome::NonTerminating,
            DecimalOutcome::Skipped,
        ]
        .map(count);
        let low = |x: &BigInt| x.magnitude().iter_u64_digits().next().unwrap_or(0).to_le_bytes();
        let digest = outcomes.iter().fold(0xCBF2_9CE4_8422_2325u64, |h, (c, o)| {
            let sign = u8::from(c.numerator < BigInt::ZERO);
            let d = denominator(c.twos, c.fives, c.extra);
            [&[sign][..], &low(&c.numerator), &low(&d), &o.tag().to_le_bytes()[..1]]
                .concat()
                .iter()
                .fold(h, |h, b| (h ^ u64::from(*b)).wrapping_mul(0x100_0000_01B3))
        });
        assert_eq!(counts, [185, 111, 15, 9], "written, over-long, non-terminating, skipped");
        assert_eq!(digest, 0xFEDF_2B59_E4C1_68FA, "the cases and their outcomes in order");
        assert_eq!(cases.0, 0x7C97_32A4_44CD_8830, "the generator's state after the cases");
    }
}
