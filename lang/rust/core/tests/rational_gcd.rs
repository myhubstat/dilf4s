//! The cost of the one gcd that checks a decoded rational is in lowest terms (`conformance.md` section 4, bounded work
//! before a refusal).

#![allow(
    clippy::unwrap_used,
    clippy::arithmetic_side_effects,
    clippy::std_instead_of_alloc,
    clippy::std_instead_of_core,
    reason = "tests fail by panicking, and run with std"
)]

use std::time::{Duration, Instant};

use dilf4s_core::{MAX_RATIONAL_BITS, Value, cbor};
use num_bigint::BigInt;
use num_traits::One;

/// The consecutive Jacobsthal numbers `(J(k + 1), J(k))` with `J(k + 1)` exactly `bits` wide: a worst case of the
/// binary gcd for their width.
fn jacobsthal(bits: u64) -> (BigInt, BigInt) {
    let (mut a, mut b) = (BigInt::one(), BigInt::one());
    while (&a * 2u8 + &b).bits() <= bits {
        let next = &a * 2u8 + &b;
        a = core::mem::replace(&mut b, next);
    }
    (b, a)
}

/// The fastest of three decodings of `k` copies of `n / d`.
fn decoding(n: &BigInt, d: &BigInt, k: usize) -> Duration {
    let bytes = cbor::encode(&Value::array(vec![Value::number(n, d).unwrap(); k]).unwrap()).unwrap();
    (0..3)
        .map(|_| {
            let start = Instant::now();
            assert!(cbor::decode(&bytes).is_ok(), "{} / {} bits decodes", n.bits(), d.bits());
            start.elapsed()
        })
        .min()
        .unwrap()
}

/// A narrow part beside a wide one costs the decoder divisions and a gcd no wider than the narrow part, not a binary gcd
/// quadratic in the wide one: a rational of `2^33219 - 1`, at the width bound, over 2, or 2 over it, decodes in under a
/// twentieth of the time the binary gcd's worst pair of the same width takes. (Run alone, the binary gcd took about
/// 0.6 times as long on the first as on the worst pair; with the Euclidean steps it takes about a thousandth.)
#[test]
fn a_narrow_part_beside_a_wide_one_runs_no_wide_binary_gcd() {
    let (n, d) = jacobsthal(MAX_RATIONAL_BITS);
    assert_eq!((n.bits(), d.bits()), (MAX_RATIONAL_BITS, MAX_RATIONAL_BITS - 1));
    let ones = (BigInt::one() << MAX_RATIONAL_BITS) - BigInt::one();
    let two = BigInt::from(2u8);
    let k = 4;
    let worst = decoding(&n, &d, k);
    for (a, b) in [(&ones, &two), (&two, &ones)] {
        let lopsided = decoding(a, b, k);
        eprintln!("{} / {} bits: {lopsided:?}; the worst pair: {worst:?}", a.bits(), b.bits());
        assert!(lopsided * 20 < worst, "{} / {} bits took {lopsided:?}, the worst pair {worst:?}", a.bits(), b.bits());
    }
}
