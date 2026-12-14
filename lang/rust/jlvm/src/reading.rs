//! The input charges of one evaluation or one read, in their normative order (`Reading.scala`, jlvm.md section 7,
//! "The order of an evaluation"): the program's bytes and then the data's, from their lengths before any byte is read;
//! the program read, each literal's exponent (text) or non-integer rational (an encoding) charged as the reader
//! reaches it, then its checks; the data read the same way. A refusal keeps the gas the charges before it took; a
//! charge past the limit is `OutOfGas`, with the whole limit used.

use core::convert::Infallible;

use dilf4s_core::metering::{self, Allowance, InputCharge, Stopped};
use dilf4s_core::{CanonicalError, MAX_DEPTH, Value, cbor, json};

use crate::ast::{Program, canonical_error};
use crate::error::{JlvmError, MalformedReason, Raise as _};
use crate::gas::Gas;
use crate::io_charges::IoCharges;
use crate::{Compiled, canonical, surface, values};

/// A program or data as a host gives it: JSON text, or canonical CBOR. An evaluation is charged for it as given
/// (jlvm.md section 7, "Inputs and results"): per byte of its text's UTF-8 or of its encoding, from the length alone
/// before any byte is read, then each literal's exponent as text is parsed, or each non-integer rational as an
/// encoding is decoded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Input<'a> {
    /// JSON text.
    Text(&'a str),
    /// Canonical CBOR.
    Cbor(&'a [u8]),
    /// JSON text a host holds in a form Rust text cannot (a lone surrogate, which a Python string can hold), as the
    /// host transcribes it: read as `text`, written so that its refusals are the given text's, and charged as the
    /// text given, `bytes` long: its UTF-8, each lone surrogate counted as the 3 bytes of its code unit's form.
    Transcribed {
        /// The text read.
        text: &'a str,
        /// The length of the text given.
        bytes: u64,
    },
}

/// What a program's read was charged, in units no schedule prices (`ChargeBasis`): its bytes as given, the units of
/// `(GCD_LIMBS + L(n) + L(d))^2` of its non-integer rationals (an encoding's) and the units of its literals' exponents
/// (a text's). Every evaluation of a [`Compiled`] program charges them again, at once.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ChargeBasis {
    /// The program's bytes as given.
    pub bytes: u64,
    /// Its non-integer rationals' units.
    pub rational_units: u64,
    /// Its literals' exponents' units.
    pub exponent_units: u64,
}

/// An input refused, or a gas limit, with the gas the charges before the refusal took: the limit when it is
/// `OutOfGas`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refused {
    /// The refusal.
    pub error: JlvmError,
    /// The gas used.
    pub gas_used: Gas,
}

/// A program as given to an evaluation ([`crate::Jlvm::evaluate_given`]).
#[derive(Clone, Copy, Debug)]
pub enum GivenProgram<'a> {
    /// Its text or encoding, charged as given.
    Input(Input<'a>),
    /// A program the host holds, charged as its canonical encoding would be.
    Program(&'a Program),
    /// A compiled program, charged its [`ChargeBasis`].
    Compiled(&'a Compiled),
}

/// Data as given to an evaluation ([`crate::Jlvm::evaluate_given`]).
#[derive(Clone, Copy, Debug)]
pub enum GivenData<'a> {
    /// Its text or encoding, charged as given.
    Input(Input<'a>),
    /// A value the host holds, charged as its canonical encoding would be.
    Value(&'a Value),
}

/// A program whose bytes are charged, not yet read: its canonical form already built when it was given as a value.
pub(crate) enum Measured<'a> {
    Source(Input<'a>),
    Value(&'a Program, Value),
    Ready(&'a Compiled),
}

/// What a read of a program ends in before it is compiled.
pub(crate) enum ProgramRead<'a> {
    Read(Program),
    Value(&'a Program),
    Ready(&'a Compiled),
}

/// A charge past the limit: the sum it would reach.
pub(crate) struct Exhausted {
    required: Gas,
}

/// `io`'s charges against `limit`, and the units the reads have asked for.
pub(crate) struct Meter {
    io: IoCharges,
    limit: Gas,
    used: Gas,
    rational_units: u64,
    exponent_units: u64,
}

impl Allowance for Meter {
    type Stop = Exhausted;

    fn take(&mut self, charge: InputCharge) -> Result<(), Exhausted> {
        match charge {
            InputCharge::Rational { numerator_width, denominator_width } => {
                let units = IoCharges::rational_units(numerator_width, denominator_width);
                self.spend(self.io.rationals(units))?;
                self.rational_units = self.rational_units.saturating_add(units);
            }
            InputCharge::Exponent { magnitude } => {
                self.spend(self.io.exponents(magnitude))?;
                self.exponent_units = self.exponent_units.saturating_add(magnitude);
            }
        }
        Ok(())
    }
}

impl Meter {
    /// A schedule's charges (none for a schedule without them) against `limit`, nothing taken.
    pub(crate) fn new(io: Option<IoCharges>, limit: Gas) -> Self {
        Self { io: io.unwrap_or(IoCharges::FREE), limit, used: Gas::ZERO, rational_units: 0, exponent_units: 0 }
    }

    /// The gas taken.
    pub(crate) const fn used(&self) -> Gas {
        self.used
    }

    /// The basis of a program of `bytes` bytes whose read asked for the units taken.
    pub(crate) const fn basis(&self, bytes: u64) -> ChargeBasis {
        ChargeBasis { bytes, rational_units: self.rational_units, exponent_units: self.exponent_units }
    }

    fn spend(&mut self, g: Gas) -> Result<(), Exhausted> {
        let after = self.used.plus(g);
        if after <= self.limit {
            self.used = after;
            Ok(())
        } else {
            Err(Exhausted { required: after })
        }
    }

    /// What `rate` pays for with what is left: every length, at a rate of 0.
    fn payable(&self, rate: Gas) -> u64 {
        self.limit.value().saturating_sub(self.used.value()).checked_div(rate.value()).unwrap_or(u64::MAX)
    }

    /// A charge of `rate` per byte of a length measured within what it pays for: `Err` of a length past that.
    fn bytes(&mut self, rate: Gas, measured: Result<u64, u64>) -> Result<u64, Refused> {
        match measured {
            Err(over) => Err(self.exhausted(&Exhausted { required: self.used.plus(rate.times(over)) })),
            Ok(n) => self.spend(rate.times(n)).map(|()| n).map_err(|e| self.exhausted(&e)),
        }
    }

    /// An input's bytes, measured within what `rate` pays for, and charged.
    fn input(&mut self, rate: Gas, input: Input<'_>) -> Result<u64, Refused> {
        let n = match input {
            Input::Text(s) => u64::try_from(s.len()).unwrap_or(u64::MAX),
            Input::Cbor(b) => u64::try_from(b.len()).unwrap_or(u64::MAX),
            Input::Transcribed { bytes, .. } => bytes,
        };
        let payable = self.payable(rate);
        self.bytes(rate, if n <= payable { Ok(n) } else { Err(n) })
    }

    pub(crate) const fn exhausted(&self, e: &Exhausted) -> Refused {
        Refused {
            error: JlvmError::OutOfGas { required: e.required.value(), available: self.limit.value() },
            gas_used: self.limit,
        }
    }

    /// `error`, keeping the gas taken before it.
    pub(crate) const fn refused(&self, error: JlvmError) -> Refused {
        Refused { error, gas_used: self.used }
    }

    /// A metered read's end, as an evaluation's: a refusal keeps the gas taken before it; a charge refused, the limit.
    fn settled<T>(
        &self,
        read: Result<T, Stopped<Exhausted>>,
        refusal: impl FnOnce(CanonicalError) -> JlvmError,
    ) -> Result<T, Refused> {
        read.map_err(|s| match s {
            Stopped::Refused(e) => self.refused(refusal(e)),
            Stopped::Exhausted(e) => self.exhausted(&e),
        })
    }
}

/// A program's text or encoding: its bytes, measured within what `program_byte` pays for, and charged (step 4).
pub(crate) fn source_bytes(meter: &mut Meter, input: Input<'_>) -> Result<u64, Refused> {
    meter.input(meter.io.program_byte, input)
}

/// A program's bytes as given, measured within what `program_byte` pays for, and charged (step 4).
pub(crate) fn program_bytes<'a>(meter: &mut Meter, program: GivenProgram<'a>) -> Result<(Measured<'a>, u64), Refused> {
    let rate = meter.io.program_byte;
    match program {
        GivenProgram::Input(input) => source_bytes(meter, input).map(|n| (Measured::Source(input), n)),
        GivenProgram::Program(p) => {
            let form = p.canonical().map_err(|e| meter.refused(e))?;
            let measured = metering::encoded_len_within(&form, meter.payable(rate));
            meter.bytes(rate, measured).map(|n| (Measured::Value(p, form), n))
        }
        GivenProgram::Compiled(c) => {
            let n = c.basis().bytes;
            meter.bytes(rate, Ok(n)).map(|n| (Measured::Ready(c), n))
        }
    }
}

/// Data's bytes as given, measured within what `data_byte` pays for, and charged (step 4).
pub(crate) fn data_bytes(meter: &mut Meter, data: &GivenData<'_>) -> Result<(), Refused> {
    let rate = meter.io.data_byte;
    match data {
        GivenData::Input(input) => meter.input(rate, *input).map(drop),
        // a value whose encoding no charge pays for is not measured: its weight may count a shared part many times
        GivenData::Value(_) if rate == Gas::ZERO && meter.io.input_rational_limbs2 == Gas::ZERO => Ok(()),
        GivenData::Value(v) => {
            let measured = metering::encoded_len_within(v, meter.payable(rate));
            meter.bytes(rate, measured).map(drop)
        }
    }
}

/// A program's text or encoding read, each charge as its reader reaches it, then its section 1 checks.
pub(crate) fn source(meter: &mut Meter, input: Input<'_>) -> Result<Program, Refused> {
    match input {
        Input::Text(s) | Input::Transcribed { text: s, .. } => {
            let read = json::parse_metered(s, meter);
            meter.settled(read, canonical_error)?;
            surface::program(s).map_err(|e| meter.refused(e))
        }
        Input::Cbor(b) => {
            let read = cbor::decode_metered(b, MAX_DEPTH, meter);
            let form = meter.settled(read, canonical_error)?;
            canonical::from_canonical(&form).map_err(|e| meter.refused(e))
        }
    }
}

/// The program read, each charge as its reader reaches it, then its section 1 checks (step 5).
pub(crate) fn program<'a>(meter: &mut Meter, measured: Measured<'a>) -> Result<ProgramRead<'a>, Refused> {
    match measured {
        Measured::Source(input) => source(meter, input).map(ProgramRead::Read),
        Measured::Value(p, form) => {
            metering::rationals(&form, meter).map(|()| ProgramRead::Value(p)).map_err(|e| meter.exhausted(&e))
        }
        Measured::Ready(c) => {
            let b = c.basis();
            let charge = meter.io.rationals(b.rational_units).plus(meter.io.exponents(b.exponent_units));
            meter.spend(charge).map_err(|e| meter.exhausted(&e))?;
            meter.rational_units = b.rational_units;
            meter.exponent_units = b.exponent_units;
            Ok(ProgramRead::Ready(c))
        }
    }
}

/// The data read, each charge as its reader reaches it (step 6): a refusal is `Malformed` `Data`.
pub(crate) fn data(meter: &mut Meter, data: GivenData<'_>) -> Result<Value, Refused> {
    let refused = |e| JlvmError::malformed(MalformedReason::Data(e));
    match data {
        GivenData::Input(Input::Text(s) | Input::Transcribed { text: s, .. }) => {
            let read = json::parse_metered(s, meter);
            let v = meter.settled(read, refused)?;
            values::from_canonical_json(v).map_err(|e| meter.refused(refused(e)))
        }
        GivenData::Input(Input::Cbor(b)) => {
            let read = cbor::decode_metered(b, MAX_DEPTH, meter);
            meter.settled(read, refused)
        }
        GivenData::Value(v) if meter.io.input_rational_limbs2 == Gas::ZERO => Ok(v.clone()),
        GivenData::Value(v) => metering::rationals(v, meter).map(|()| v.clone()).map_err(|e| meter.exhausted(&e)),
    }
}

/// The units of `(GCD_LIMBS + L(n) + L(d))^2` of the non-integer rationals in `form`, as a read of its encoding would
/// ask for them.
pub(crate) fn rational_units(form: &Value) -> u64 {
    struct Counting(u64);
    impl Allowance for Counting {
        type Stop = Infallible;
        fn take(&mut self, charge: InputCharge) -> Result<(), Infallible> {
            if let InputCharge::Rational { numerator_width, denominator_width } = charge {
                self.0 = self.0.saturating_add(IoCharges::rational_units(numerator_width, denominator_width));
            }
            Ok(())
        }
    }
    let mut counting = Counting(0);
    match metering::rationals(form, &mut counting) {
        Ok(()) => counting.0,
        Err(never) => match never {},
    }
}
