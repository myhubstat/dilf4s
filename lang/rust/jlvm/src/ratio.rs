//! Exact rational arithmetic for the operations (`numerics` `Ratio.scala`): always reduced, with a positive
//! denominator. Not a value type: operations convert to and from [`Value`] at their edges.

use core::cmp::Ordering;

use dilf4s_core::{Fraction, NumberError, Value};
use num_bigint::BigInt;
use num_integer::Integer;
use num_traits::{One, Signed, Zero};

// Big-integer arithmetic through methods: it cannot overflow (it allocates), and every division is by a value already
// shown to be non-zero (a zero divisor gives 0 here instead of panicking).
fn mul(a: &BigInt, b: &BigInt) -> BigInt {
    a.checked_mul(b).unwrap_or_default()
}

fn add(a: &BigInt, b: &BigInt) -> BigInt {
    a.checked_add(b).unwrap_or_default()
}

fn sub(a: &BigInt, b: &BigInt) -> BigInt {
    a.checked_sub(b).unwrap_or_default()
}

/// Truncated quotient and remainder.
fn div_rem(a: &BigInt, b: &BigInt) -> (BigInt, BigInt) {
    if b.is_zero() { (BigInt::zero(), BigInt::zero()) } else { a.div_rem(b) }
}

fn div(a: &BigInt, b: &BigInt) -> BigInt {
    div_rem(a, b).0
}

/// `numerator / denominator`, gcd-reduced, `denominator > 0`: a [`Fraction`], so a value is built from it with no
/// second gcd.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Ratio(Fraction);

impl Ratio {
    pub(crate) fn integer(n: BigInt) -> Self {
        Self(Fraction::integer(n))
    }

    pub(crate) fn zero() -> Self {
        Self::integer(BigInt::zero())
    }

    pub(crate) fn one() -> Self {
        Self::integer(BigInt::one())
    }

    /// Callers guarantee `d != 0`. [`Fraction::reduce`] takes Euclidean steps before its gcd, so a wide numerator over a
    /// narrow denominator costs divisions and a gcd no wider than the narrow one, not a binary gcd over the wide one's
    /// length; a denominator of one runs no gcd at all.
    fn reduced(n: &BigInt, d: &BigInt) -> Self {
        // the zero only when d == 0, which callers exclude
        Self(Fraction::reduce(n, d).unwrap_or_else(|_| Fraction::integer(BigInt::zero())))
    }

    /// `n / d`, or `None` when `d` is zero.
    #[cfg(test)]
    pub(crate) fn of(n: &BigInt, d: &BigInt) -> Option<Self> {
        Fraction::reduce(n, d).ok().map(Self)
    }

    /// The number a value holds, if it is one.
    pub(crate) fn from_value(v: &Value) -> Option<Self> {
        match v {
            Value::Int(i) => Some(Self::integer(i.as_bigint().clone())),
            Value::Rational(r) => Some(Self(Fraction::from(r))),
            _ => None,
        }
    }

    /// The value in the single numeric domain, or the refusal of a number wider than the data model allows
    /// ([`dilf4s_core::MAX_INTEGER_BITS`], [`dilf4s_core::MAX_RATIONAL_BITS`]; within the JLVM's number bound it never
    /// is). Already reduced, so no gcd.
    pub(crate) fn to_value(&self) -> Result<Value, NumberError> {
        self.0.to_value()
    }

    pub(crate) const fn numerator(&self) -> &BigInt {
        self.0.numerator()
    }

    pub(crate) const fn denominator(&self) -> &BigInt {
        self.0.denominator()
    }

    pub(crate) fn is_integer(&self) -> bool {
        self.denominator().is_one()
    }

    pub(crate) fn neg(&self) -> Self {
        Self(self.0.negate())
    }

    pub(crate) fn abs(&self) -> Self {
        Self(self.0.abs())
    }

    pub(crate) fn add(&self, o: &Self) -> Self {
        let (n, d, on, od) = (self.numerator(), self.denominator(), o.numerator(), o.denominator());
        Self::reduced(&add(&mul(n, od), &mul(on, d)), &mul(d, od))
    }

    pub(crate) fn sub(&self, o: &Self) -> Self {
        self.add(&o.neg())
    }

    pub(crate) fn mul(&self, o: &Self) -> Self {
        Self::reduced(&mul(self.numerator(), o.numerator()), &mul(self.denominator(), o.denominator()))
    }

    /// `None` for zero. The inverse of a reduced fraction is reduced: no gcd.
    pub(crate) fn inverse(&self) -> Option<Self> {
        self.0.inverse().ok().map(Self)
    }

    /// `None` on division by zero.
    pub(crate) fn div(&self, o: &Self) -> Option<Self> {
        o.inverse().map(|i| self.mul(&i))
    }

    /// Integer power; a negative exponent inverts, so zero to a negative power is `None` (division by zero). Powers
    /// of coprime parts are coprime, so the result is built reduced, with no gcd.
    pub(crate) fn pow(&self, exponent: i64) -> Option<Self> {
        let e = usize::try_from(exponent.unsigned_abs()).ok()?;
        let base = if exponent >= 0 { Some(self.clone()) } else { self.inverse() }?;
        Some(Self(base.0.pow(e)))
    }

    pub(crate) fn cmp(&self, o: &Self) -> Ordering {
        mul(self.numerator(), o.denominator()).cmp(&mul(o.numerator(), self.denominator()))
    }

    /// Round toward zero.
    pub(crate) fn truncate(&self) -> BigInt {
        div(self.numerator(), self.denominator())
    }

    pub(crate) fn floor(&self) -> BigInt {
        let (q, r) = div_rem(self.numerator(), self.denominator());
        if self.numerator().is_negative() && !r.is_zero() { sub(&q, &BigInt::one()) } else { q }
    }

    pub(crate) fn ceil(&self) -> BigInt {
        let (q, r) = div_rem(self.numerator(), self.denominator());
        if self.numerator().is_positive() && !r.is_zero() { add(&q, &BigInt::one()) } else { q }
    }

    /// Half away from zero.
    pub(crate) fn round_half_up(&self) -> BigInt {
        let two = BigInt::from(2u8);
        let q = div(&add(&mul(&self.numerator().abs(), &two), self.denominator()), &mul(self.denominator(), &two));
        mul(&q, &self.numerator().signum())
    }

    /// Half to even.
    pub(crate) fn round_half_even(&self) -> BigInt {
        let lo = self.floor();
        let twice = mul(&sub(self.numerator(), &mul(&lo, self.denominator())), &BigInt::from(2u8));
        let up = |lo: &BigInt| add(lo, &BigInt::one());
        match twice.cmp(self.denominator()) {
            Ordering::Less => lo,
            Ordering::Equal if lo.is_even() => lo,
            Ordering::Greater | Ordering::Equal => up(&lo),
        }
    }

    /// Truncated remainder `a - b * truncate(a / b)`; `None` on division by zero.
    pub(crate) fn rem(&self, o: &Self) -> Option<Self> {
        self.div(o).map(|q| self.sub(&o.mul(&Self::integer(q.truncate()))))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "tests fail by panicking")]

    use dilf4s_core::{MAX_RATIONAL_BITS, NumberError, Rational, Value};
    use num_bigint::BigInt;
    use num_integer::Integer;
    use num_traits::{One, Signed, Zero};

    use super::Ratio;

    /// A ratio past the data model's bound has no value: the refusal is typed, never a stand-in value.
    #[test]
    fn a_ratio_wider_than_the_data_model_is_refused_not_replaced() {
        let wide = BigInt::one() << MAX_RATIONAL_BITS;
        let three = BigInt::from(3u8);
        assert_eq!(
            Ratio::of(&wide, &three).map(|r| r.to_value()),
            Some(Err(NumberError::RationalTooWide { limit: MAX_RATIONAL_BITS }))
        );
        assert_eq!(
            Ratio::of(&BigInt::one(), &three).map(|r| r.to_value()),
            Some(Value::number(&BigInt::one(), &three))
        );
        assert_eq!(
            Ratio::integer(wide.clone()).to_value(),
            Err(NumberError::IntegerTooWide { limit: dilf4s_core::MAX_INTEGER_BITS })
        );
        let widest = &wide - BigInt::one();
        assert_eq!(Ratio::integer(widest.clone()).to_value(), Value::integer(widest).map_err(NumberError::from));
    }

    /// The fraction `n / d` reduced by the plain gcd, as before the Euclidean steps: the reference the operations must
    /// equal.
    fn by_gcd(n: &BigInt, d: &BigInt) -> (BigInt, BigInt) {
        let g = n.gcd(d);
        let (n, d) = (super::div(n, &g), super::div(d, &g));
        if d.is_negative() { (super::sub(&BigInt::zero(), &n), super::sub(&BigInt::zero(), &d)) } else { (n, d) }
    }

    /// The value of reduced parts, built by the checked constructors, not through [`dilf4s_core::Fraction`].
    fn value_of((n, d): (BigInt, BigInt)) -> Result<Value, NumberError> {
        if d.is_one() {
            Value::integer(n).map_err(NumberError::from)
        } else {
            Rational::new(n, d).map(Value::Rational).ok_or(NumberError::RationalTooWide { limit: MAX_RATIONAL_BITS })
        }
    }

    fn parts(r: &Ratio) -> (BigInt, BigInt) {
        (r.numerator().clone(), r.denominator().clone())
    }

    /// Sums, differences, products, quotients and powers of a wide integer and a narrow rational (the red-team's R1
    /// shape), of two wide rationals and of narrow ones equal the plain gcd reduction of their cross products, and
    /// their values are those of the reference parts.
    #[test]
    fn the_operations_reduce_as_the_plain_gcd_does() {
        let wide = (BigInt::one() << 4095u32) - BigInt::from(1u8);
        let odd_wide = (BigInt::one() << 4000u32) * BigInt::from(3u8) + BigInt::from(7u8);
        let numbers = [
            Ratio::integer(wide.clone()),
            Ratio::integer(-wide.clone()),
            Ratio::integer(BigInt::one() << 4095u32),
            Ratio::of(&BigInt::one(), &BigInt::from(2u8)).unwrap(),
            Ratio::of(&BigInt::from(-1), &BigInt::from(5u8)).unwrap(),
            Ratio::of(&BigInt::from(6u8), &BigInt::from(4u8)).unwrap(),
            Ratio::of(&odd_wide, &(&wide * BigInt::from(2u8))).unwrap(),
            Ratio::of(&(&wide * BigInt::from(9u8)), &(BigInt::from(6u8) * &odd_wide)).unwrap(),
            Ratio::zero(),
            Ratio::one(),
        ];
        for a in &numbers {
            for b in &numbers {
                let (an, ad, bn, bd) = (a.numerator(), a.denominator(), b.numerator(), b.denominator());
                let sum = by_gcd(&(an * bd + bn * ad), &(ad * bd));
                let difference = by_gcd(&(an * bd - bn * ad), &(ad * bd));
                let product = by_gcd(&(an * bn), &(ad * bd));
                assert_eq!(parts(&a.add(b)), sum, "{a:?} + {b:?}");
                assert_eq!(parts(&a.sub(b)), difference, "{a:?} - {b:?}");
                assert_eq!(parts(&a.mul(b)), product, "{a:?} * {b:?}");
                assert_eq!(a.div(b).map(|q| parts(&q)), (!bn.is_zero()).then(|| by_gcd(&(an * bd), &(ad * bn))));
                for (r, expected) in [(a.add(b), sum), (a.sub(b), difference), (a.mul(b), product)] {
                    assert_eq!(r.to_value(), value_of(expected), "{r:?}");
                }
            }
            for e in [0i64, 1, 2, 3, -1, -2] {
                let expected = if e >= 0 {
                    let e = usize::try_from(e).unwrap();
                    Some(by_gcd(
                        &num_traits::pow(a.numerator().clone(), e),
                        &num_traits::pow(a.denominator().clone(), e),
                    ))
                } else {
                    let e = usize::try_from(-e).unwrap();
                    (!a.numerator().is_zero()).then(|| {
                        by_gcd(&num_traits::pow(a.denominator().clone(), e), &num_traits::pow(a.numerator().clone(), e))
                    })
                };
                assert_eq!(a.pow(e).map(|p| parts(&p)), expected, "{a:?} ^ {e}");
            }
        }
    }
}
