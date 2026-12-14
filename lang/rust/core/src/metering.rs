//! Metered reading (`Metering.scala`, docs/specs/jlvm.md section 7, "Inputs and results"): the charges a reader asks
//! for, from sizes it knows before the work each pays for, and how a read ends when one is refused. Core prices
//! nothing: the JLVM's allowance does.

use alloc::vec;
use alloc::vec::Vec;
use core::convert::Infallible;

use num_bigint::BigInt;
use num_traits::Signed;

use crate::error::CanonicalError;
use crate::value::Value;

/// A charge a metered reader asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InputCharge {
    /// A non-integer rational's numerator and denominator, by their encoded widths in bytes: the head argument's (0, 1,
    /// 2, 4 or 8) for a part held in its head, a bignum's payload length otherwise. Asked once every check of the
    /// rational's shape has passed, before the gcd that checks lowest terms.
    Rational {
        /// The numerator's encoded width.
        numerator_width: u64,
        /// The denominator's encoded width.
        denominator_width: u64,
    },
    /// A JSON number's exponent magnitude, in the units the exponent budget counts (at most the largest scale plus
    /// one). Asked once the number's text has passed its digit, scale and budget checks, before it is converted; an
    /// exponent of 0 asks for none.
    Exponent {
        /// The magnitude.
        magnitude: u64,
    },
}

/// How a metered read takes a charge, or stops with [`Allowance::Stop`].
pub trait Allowance {
    /// Why a charge is refused.
    type Stop;

    /// Takes `charge`, or refuses it.
    ///
    /// # Errors
    /// The allowance does not cover the charge.
    fn take(&mut self, charge: InputCharge) -> Result<(), Self::Stop>;
}

/// No bound: every charge is covered.
#[derive(Debug, Clone, Copy, Default)]
pub struct Unlimited;

impl Allowance for Unlimited {
    type Stop = Infallible;
    fn take(&mut self, _: InputCharge) -> Result<(), Infallible> {
        Ok(())
    }
}

/// Why a metered read did not read its value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Stopped<S> {
    /// The input refused, after the charges taken before the refusal.
    Refused(CanonicalError),
    /// A charge the allowance did not cover: nothing past it was read.
    Exhausted(S),
}

impl<S> From<CanonicalError> for Stopped<S> {
    fn from(e: CanonicalError) -> Self {
        Self::Refused(e)
    }
}

/// An unlimited read's refusal: no charge stops it.
pub(crate) fn unlimited<T>(r: Result<T, Stopped<Infallible>>) -> Result<T, CanonicalError> {
    r.map_err(|s| match s {
        Stopped::Refused(e) => e,
        Stopped::Exhausted(never) => match never {},
    })
}

/// The encoded width of a rational's part `n`, as [`InputCharge::Rational`] states it: a part below 2^64 in magnitude
/// (`n`, or `-1 - n` for a negative one) is held in its head, whose argument takes 0, 1, 2, 4 or 8 bytes; a wider one
/// is a bignum, whose payload is its magnitude's bytes.
pub fn part_width(n: &BigInt) -> u64 {
    let m = if n.is_negative() { -n - 1 } else { n.clone() };
    let bits = m.bits();
    if bits > 64 {
        bits.div_ceil(8)
    } else if m < BigInt::from(24u8) {
        0
    } else if bits <= 8 {
        1
    } else if bits <= 16 {
        2
    } else if bits <= 32 {
        4
    } else {
        8
    }
}

/// Takes the charge of every non-integer rational `v` holds, as its canonical encoding would state each: the charges
/// a metered decoder takes reading that encoding. The value is walked with an explicit stack, each shared part once per
/// place it occupies, so a caller bounds the walk first (its encoding's length, which is never shorter than the walk).
///
/// # Errors
/// The allowance refuses a charge.
pub fn rationals<A: Allowance + ?Sized>(v: &Value, allowance: &mut A) -> Result<(), A::Stop> {
    let mut todo: Vec<&Value> = vec![v];
    while let Some(next) = todo.pop() {
        match next {
            Value::Rational(r) => allowance.take(InputCharge::Rational {
                numerator_width: part_width(r.numerator()),
                denominator_width: part_width(r.denominator()),
            })?,
            Value::Array(a) => todo.extend(a.items()),
            Value::Map(m) => todo.extend(m.values()),
            _ => {}
        }
    }
    Ok(())
}

/// The length of `v`'s canonical encoding if it is at most `max`, measured without encoding it; otherwise `Err` of a
/// length past `max` (its weight, when that already is, which needs no walk). A value's weight is never more than its
/// encoding's length, so the walk, linear in the weight, is bounded by `max`; no ceiling applies but `max`'s.
///
/// # Errors
/// The encoding is longer than `max`.
pub fn encoded_len_within(v: &Value, max: u64) -> Result<u64, u64> {
    if v.weight() > max {
        return Err(v.weight());
    }
    crate::cbor::measured_within(v, usize::try_from(max).unwrap_or(usize::MAX))
        .map(crate::cbor::length)
        .ok_or_else(|| max.saturating_add(1))
}
