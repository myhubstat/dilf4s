//! Schedule v2's charges for what an evaluation reads and what it returns (`IoCharges.scala`, jlvm.md section 7,
//! "Inputs and results"). Priced from the hosted-runner calibration campaign of 2026-12-02, `result_byte` from those of
//! 2026-12-05 and `input_rational_limbs2` from those of 2026-12-10.

use dilf4s_core::Value;

use crate::error::JlvmError;
use crate::gas::{GCD_LIMBS, Gas};

/// The rates. Each is taken before the work it pays for, from a size known before that work.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IoCharges {
    /// Per byte of the program as given (its text or canonical form): read, then compiled.
    pub program_byte: Gas,
    /// Per byte of the data's encoding as given: read only.
    pub data_byte: Gas,
    /// Per unit of `(GCD_LIMBS + L(n) + L(d))^2` of each non-integer rational decoded, for its parts' encoded widths
    /// `n` and `d` in bytes, where `L(w)` is 0 for a part of at most 8 bytes and `ceil(w/8)` for a bignum's payload.
    pub input_rational_limbs2: Gas,
    /// Per unit of each number literal's exponent magnitude, before it is converted.
    pub literal_exponent: Gas,
    /// Per byte of the result's canonical encoding.
    pub result_byte: Gas,
}

impl IoCharges {
    /// Schedule v2's (`IoCharges.V2`): the highest JVM process's gas per unit in the hosted-runner campaign of
    /// 2026-12-02, `result_byte` in those of 2026-12-05 and `input_rational_limbs2` in those of 2026-12-10, rounded up
    /// (the JVM is the higher backend for each).
    pub const V2: Self = Self {
        program_byte: Gas::new(208),
        data_byte: Gas::new(49),
        input_rational_limbs2: Gas::new(5),
        literal_exponent: Gas::new(6),
        result_byte: Gas::new(27),
    };

    /// A program of `bytes` bytes, as text or canonical form.
    #[must_use]
    pub const fn program(&self, bytes: u64) -> Gas {
        self.program_byte.times(bytes)
    }

    /// Data whose encoding is `bytes` bytes.
    #[must_use]
    pub const fn data(&self, bytes: u64) -> Gas {
        self.data_byte.times(bytes)
    }

    /// No charge: a schedule without input and result charges reads and returns for nothing.
    pub const FREE: Self = Self {
        program_byte: Gas::ZERO,
        data_byte: Gas::ZERO,
        input_rational_limbs2: Gas::ZERO,
        literal_exponent: Gas::ZERO,
        result_byte: Gas::ZERO,
    };

    /// A non-integer rational whose numerator's and denominator's encoded widths are `numerator` and `denominator`
    /// bytes.
    #[must_use]
    pub const fn rational(&self, numerator: u64, denominator: u64) -> Gas {
        self.rationals(Self::rational_units(numerator, denominator))
    }

    /// Non-integer rationals of `units` units of `(GCD_LIMBS + L(n) + L(d))^2` in all.
    #[must_use]
    pub const fn rationals(&self, units: u64) -> Gas {
        self.input_rational_limbs2.times(units)
    }

    /// The units of `(GCD_LIMBS + L(n) + L(d))^2` of a non-integer rational whose parts' encoded widths are `numerator`
    /// and `denominator` bytes (`IoCharges.rationalUnits`), saturated.
    #[must_use]
    pub const fn rational_units(numerator: u64, denominator: u64) -> u64 {
        let limbs = GCD_LIMBS.saturating_add(Self::part_limbs(numerator)).saturating_add(Self::part_limbs(denominator));
        limbs.saturating_mul(limbs)
    }

    /// What a program read is charged again when its [`crate::Compiled`] form is evaluated: its bytes, its rationals'
    /// units and its exponents' units.
    #[must_use]
    pub const fn basis(&self, basis: &crate::ChargeBasis) -> Gas {
        self.program(basis.bytes).plus(self.rationals(basis.rational_units)).plus(self.exponents(basis.exponent_units))
    }

    /// `L`, the limbs a rational's part counts from its encoded width of `bytes` bytes. A part of at most 8 bytes is a
    /// value below 2^64 held in its CBOR head, and counts 0: `GCD_LIMBS`' fixed 8 pays for a gcd of such parts. A wider
    /// part is a bignum's payload, in whole limbs of 8 rounded up: `8k + 1` to `8k + 8` bytes count `k + 1`, and a
    /// canonical bignum has at least 9 bytes, so 2 limbs.
    const fn part_limbs(bytes: u64) -> u64 {
        if bytes <= 8 { 0 } else { bytes.div_ceil(8) }
    }

    /// Number literals whose exponents' magnitudes total `magnitude`.
    #[must_use]
    pub const fn exponents(&self, magnitude: u64) -> Gas {
        self.literal_exponent.times(magnitude)
    }

    /// A result whose canonical encoding is `bytes` bytes.
    #[must_use]
    pub const fn result(&self, bytes: u64) -> Gas {
        self.result_byte.times(bytes)
    }

    /// The result charge on `value` with `left` gas left (`IoCharges.resulted`): `Ok` of it when `value`'s encoding is
    /// at most the bytes `left` pays for, and otherwise `Err` of the smallest charge over `left`, one byte more than it
    /// pays for. The encoding is measured only that far, so a shared structure that expands past it is not walked.
    ///
    /// # Errors
    ///
    /// The smallest charge over `left`, when the encoding is longer than `left` pays for.
    pub fn resulted(&self, value: &Value, left: Gas) -> Result<Gas, Gas> {
        let Some(payable) = left.value().checked_div(self.result_byte.value()) else { return Ok(Gas::ZERO) };
        let max = usize::try_from(payable.min(MAX_ENCODED_BYTES)).unwrap_or(usize::MAX);
        dilf4s_core::cbor::encoded_len_within(value, max)
            .map(|bytes| self.result(u64::try_from(bytes).unwrap_or(u64::MAX)))
            .map_err(|_| self.result_byte.times(payable.saturating_add(1)))
    }
}

/// The encoding ceiling every SDK applies, `2^31 - 9` bytes (`cbor::MAX_ENCODED_BYTES`): a result's weight bound keeps
/// its encoding far below it.
const MAX_ENCODED_BYTES: u64 = dilf4s_core::generated::limits::CANONICAL_MAX_ENCODED_BYTES;

/// An evaluation's gas used and result once a schedule with [`IoCharges`] has charged the value it returns, last
/// (jlvm.md section 7). Over the limit, the whole limit is used.
pub(crate) fn charged(
    io: Option<IoCharges>,
    limit: Gas,
    used: Gas,
    result: Result<Value, JlvmError>,
) -> (Gas, Result<Value, JlvmError>) {
    match (io, result) {
        (Some(io), Ok(value)) => match io.resulted(&value, Gas::new(limit.value().saturating_sub(used.value()))) {
            Ok(charge) => (used.plus(charge), Ok(value)),
            Err(over) => {
                (limit, Err(JlvmError::OutOfGas { required: used.plus(over).value(), available: limit.value() }))
            }
        },
        (_, result) => (used, result),
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use alloc::collections::BTreeMap;
    use alloc::vec;

    use dilf4s_core::Value;

    use super::IoCharges;
    use crate::{Config, Gas, GasLimit, GasSchedule, Jlvm, JlvmError, Native, Outcome, parse};

    /// Schedule v2's operations with no input or result charge: the baseline the result charge is measured against.
    const NO_IO: GasSchedule = GasSchedule { io: None, ..GasSchedule::V2 };

    /// Schedule v2's operations with its result charge alone, so the inputs' charges do not move the gas compared.
    const WITH_IO: GasSchedule = GasSchedule {
        io: Some(IoCharges { result_byte: IoCharges::V2.result_byte, ..IoCharges::FREE }),
        ..GasSchedule::V2
    };

    /// 60 texts, then `[acc, acc]` `doublings` times: shared, so cheap to build, and its encoding doubles each time.
    fn doubled(doublings: u32) -> Value {
        let first = Value::array(vec![Value::text("abcdefgh"); 60]).unwrap_or_else(|e| panic!("{e:?}"));
        (0..doublings).fold(first, |acc, _| Value::array(vec![acc.clone(), acc]).unwrap_or_else(|e| panic!("{e:?}")))
    }

    fn run(program: &str, data: &Value, schedule: GasSchedule) -> Outcome {
        run_within(program, data, schedule, GasLimit::DEFAULT.0.value())
    }

    fn run_within(program: &str, data: &Value, schedule: GasSchedule, limit: u64) -> Outcome {
        let jlvm = Jlvm::new(Native::new().unwrap_or_else(|e| panic!("{e:?}")));
        let program = parse(program).unwrap_or_else(|e| panic!("{e:?}"));
        jlvm.evaluate(&program, data, &BTreeMap::new(), &Config { limit: GasLimit(Gas::new(limit)), schedule })
    }

    #[test]
    fn a_result_within_the_gas_left_pays_per_byte_of_its_encoding() {
        let data = doubled(2);
        let (v1, v2) = (run(r#"{"var":""}"#, &data, NO_IO), run(r#"{"var":""}"#, &data, WITH_IO));
        let bytes = u64::try_from(dilf4s_core::cbor::encode(&data).unwrap().len()).unwrap_or(u64::MAX);
        assert_eq!(v1.result, Ok(data.clone()));
        assert_eq!(v2.result, Ok(data));
        assert_eq!(v2.gas_used.value(), v1.gas_used.value() + 27 * bytes);
    }

    #[test]
    fn a_shared_result_the_gas_left_cannot_pay_for_is_out_of_gas_one_byte_past_it() {
        let data = doubled(12);
        let (v1, v2) = (run(r#"{"var":""}"#, &data, NO_IO), run(r#"{"var":""}"#, &data, WITH_IO));
        let limit = GasLimit::DEFAULT.0.value();
        let payable = (limit - v1.gas_used.value()) / 27;
        assert_eq!(v1.result, Ok(data.clone()));
        assert!(dilf4s_core::cbor::encoded_len_within(&data, usize::try_from(payable).unwrap_or(usize::MAX)).is_err());
        assert_eq!(
            v2.result,
            Err(JlvmError::OutOfGas { required: v1.gas_used.value() + 27 * (payable + 1), available: limit })
        );
        assert_eq!(v2.gas_used.value(), limit);
    }

    #[test]
    fn a_result_the_gas_left_pays_for_exactly_passes_and_one_gas_less_is_out_of_gas() {
        let data = doubled(2);
        let used = run(r#"{"var":""}"#, &data, NO_IO).gas_used.value();
        let bytes = u64::try_from(dilf4s_core::cbor::encode(&data).unwrap().len()).unwrap_or(u64::MAX);
        assert!(data.weight() < bytes, "the weight fits under the budget, so the length is measured");
        let exact = run_within(r#"{"var":""}"#, &data, WITH_IO, used + 27 * bytes);
        let short = run_within(r#"{"var":""}"#, &data, WITH_IO, used + 27 * bytes - 1);
        assert_eq!(exact.result, Ok(data));
        assert_eq!(exact.gas_used.value(), used + 27 * bytes);
        assert_eq!(
            short.result,
            Err(JlvmError::OutOfGas { required: used + 27 * bytes, available: used + 27 * bytes - 1 })
        );
        assert_eq!(short.gas_used.value(), used + 27 * bytes - 1);
    }

    #[test]
    fn a_failure_pays_no_result_charge() {
        let (v1, v2) = (run(r#"{"/":[1,0]}"#, &Value::Null, NO_IO), run(r#"{"/":[1,0]}"#, &Value::Null, WITH_IO));
        assert!(v1.result.is_err());
        assert_eq!(v1.result, v2.result);
        assert_eq!(v1.gas_used, v2.gas_used);
    }
}
